import dotenv from 'dotenv';
import express, { type Request, type Response } from 'express';
import rateLimit from 'express-rate-limit';
import fs from 'fs';
import path from 'path';
import { z } from 'zod';
import {
  type AuthRequest,
  hashPassword,
  issueOtp,
  optionalAuth,
  requireAuth,
  requireRole,
  signToken,
  toSafeUser,
  verifyOtpChallenge,
  verifyPassword,
} from './src/server/auth.ts';
import { genId, genOtp4, getDb, roundMoney, withTransaction } from './src/server/db.ts';
import {
  addAuditLog,
  enrichShopProduct,
  enrichSubOrder,
  evaluateCoupon,
  parseSimpleCsv,
  pushNotification,
  resolveCommissionRate,
  resolveDeliveryFee,
  slugify,
} from './src/server/helpers.ts';
import { marketplaceService } from './src/server/services/marketplaceService.ts';
import type { OrderStatus, PaymentMethod, UserRole, VerificationStatus } from './src/server/types.ts';

dotenv.config();

const app = express();
const PORT = Number(process.env['PORT'] || 3000);
const isProduction = process.env['NODE_ENV'] === 'production';

app.set('trust proxy', 1);
app.use(express.json({ limit: '2mb' }));

// Rate limiters
const generalLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 240,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many requests. Please try again in a moment.' },
});
const authLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 40,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many sign-in attempts. Please wait a minute.' },
});

app.use('/api', generalLimiter);
app.use('/api/auth', authLimiter);

// ---------------------------------------------------------------------------
// Health & Public Config
// ---------------------------------------------------------------------------
app.get('/api/health', (_req, res) => {
  res.json({ ok: true, service: 'apnabazaar', architecture: '3-tier' });
});

app.get('/api/config', (_req, res) => {
  res.json(marketplaceService.getPublicConfig());
});

// ---------------------------------------------------------------------------
// Auth & User Profile
// ---------------------------------------------------------------------------
const phoneSchema = z.string().regex(/^[6-9]\d{9}$/, 'Enter a valid 10-digit Indian mobile number.');

app.post('/api/auth/otp/request', (req, res) => {
  const parsed = z.object({ phone: phoneSchema }).safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid mobile number.' });
    return;
  }
  const { code, expiresInSec } = issueOtp(parsed.data.phone);
  const smsConfigured = Boolean(process.env['SMS_PROVIDER_KEY']);
  res.json({
    sent: true,
    expiresInSec,
    isDemoOtp: !smsConfigured,
    // In preview without SMS gateway configured, return the OTP clearly labeled as Demo OTP
    ...(smsConfigured ? {} : { demoOtp: code }),
  });
});

app.post('/api/auth/otp/verify', async (req, res) => {
  const parsed = z
    .object({
      phone: phoneSchema,
      otp: z.string().min(4).max(8),
      name: z.string().min(2).max(80).optional(),
      preferredLanguage: z.enum(['en', 'hi']).optional(),
    })
    .safeParse(req.body);

  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid OTP request.' });
    return;
  }
  const check = verifyOtpChallenge(parsed.data.phone, parsed.data.otp);
  if (!check.ok) {
    res.status(400).json({ error: check.error });
    return;
  }

  try {
    const result = await withTransaction((db) => {
      let user = db.users.find((u) => u.phone === parsed.data.phone);
      if (!user) {
        const creds = hashPassword(genId('otp-user'));
        user = {
          id: genId('u'),
          name: parsed.data.name?.trim() || `Customer ${parsed.data.phone.slice(-4)}`,
          phone: parsed.data.phone,
          role: 'customer',
          passwordHash: creds.hash,
          passwordSalt: creds.salt,
          preferredLanguage: parsed.data.preferredLanguage ?? 'en',
          isActive: true,
          createdAt: new Date().toISOString(),
        };
        db.users.push(user);
        db.customerProfiles.push({
          userId: user.id,
          wishlistShopProductIds: [],
          recentlyViewedShopProductIds: [],
        });
      }
      if (!user.isActive) {
        throw new Error('ACCOUNT_DISABLED');
      }
      const token = signToken(user);
      return { token, user: toSafeUser(user) };
    });
    res.json(result);
  } catch (error) {
    const msg = error instanceof Error && error.message === 'ACCOUNT_DISABLED'
      ? 'This account has been deactivated. Contact support.'
      : 'Unable to complete OTP sign-in.';
    res.status(403).json({ error: msg });
  }
});

app.post('/api/auth/register', async (req, res) => {
  const parsed = z
    .object({
      name: z.string().min(2).max(80),
      phone: phoneSchema,
      email: z.string().email().optional().or(z.literal('')),
      password: z.string().min(6).max(100),
      role: z.enum(['customer', 'seller', 'delivery']),
      preferredLanguage: z.enum(['en', 'hi']).optional(),
      // Seller optional onboarding fields
      shopName: z.string().min(2).max(100).optional(),
      shopCategoryId: z.string().optional(),
      shopAddress: z.string().max(200).optional(),
      pincode: z.string().regex(/^\d{6}$/).optional(),
      onboardingMethod: z.enum(['self-service', 'assisted']).optional(),
      // Delivery partner fields
      vehicleType: z.enum(['bicycle', 'scooter', 'motorcycle', 'e-rickshaw']).optional(),
      vehicleNumber: z.string().max(30).optional(),
    })
    .safeParse(req.body);

  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid registration details.' });
    return;
  }

  try {
    const data = parsed.data;
    const result = await withTransaction((db) => {
      if (db.users.some((u) => u.phone === data.phone)) {
        throw new Error('PHONE_EXISTS');
      }
      const cleanEmail = data.email?.trim().toLowerCase() || undefined;
      if (cleanEmail && db.users.some((u) => u.email?.toLowerCase() === cleanEmail)) {
        throw new Error('EMAIL_EXISTS');
      }
      const { hash, salt } = hashPassword(data.password);
      const userId = genId('u');
      const user = {
        id: userId,
        name: data.name.trim(),
        phone: data.phone,
        email: cleanEmail,
        role: data.role as UserRole,
        passwordHash: hash,
        passwordSalt: salt,
        preferredLanguage: data.preferredLanguage ?? 'en',
        isActive: true,
        createdAt: new Date().toISOString(),
      };
      db.users.push(user);

      if (data.role === 'customer') {
        db.customerProfiles.push({
          userId,
          wishlistShopProductIds: [],
          recentlyViewedShopProductIds: [],
        });
      } else if (data.role === 'seller') {
        const shopName = data.shopName?.trim() || `${data.name.trim()} Store`;
        const catId = data.shopCategoryId && db.categories.some((c) => c.id === data.shopCategoryId)
          ? data.shopCategoryId
          : db.categories[0]?.id ?? 'cat-grocery';
        const pin = data.pincode ?? '458883';
        db.sellerProfiles.push({
          userId,
          ownerName: data.name.trim(),
          onboardingMethod: data.onboardingMethod ?? 'self-service',
          verificationStatus: 'pending',
          createdAt: new Date().toISOString(),
        });
        const shopId = genId('shop');
        db.shops.push({
          id: shopId,
          sellerUserId: userId,
          name: shopName,
          nameHi: shopName,
          slug: `${slugify(shopName)}-${Math.random().toString(36).slice(2, 5)}`,
          description: 'New local partner store awaiting catalog setup and admin verification.',
          descriptionHi: 'नया स्थानीय स्टोर — कैटलॉग और सत्यापन प्रक्रियाधीन।',
          categoryId: catId,
          phone: data.phone,
          address: data.shopAddress?.trim() || 'Main Market Road',
          villageOrTown: db.settings.operatingTown,
          area: 'Town Center',
          pincode: pin,
          serviceablePincodes: [pin],
          deliveryRadiusKm: db.settings.defaultDeliveryRadiusKm,
          openingTime: '08:00',
          closingTime: '21:00',
          prepTimeMinutes: 30,
          isOpen: true,
          isFeatured: false,
          verificationStatus: 'pending',
          rating: 5.0,
          reviewCount: 0,
          createdAt: new Date().toISOString(),
        });
        db.users
          .filter((u) => u.role === 'admin')
          .forEach((admin) =>
            pushNotification(db, admin.id, 'New Shop Registration', `${shopName} registered and awaits verification.`, shopId),
          );
      } else if (data.role === 'delivery') {
        const dpId = genId('dp');
        db.deliveryPartners.push({
          id: dpId,
          userId,
          name: data.name.trim(),
          phone: data.phone,
          vehicleType: data.vehicleType ?? 'scooter',
          vehicleNumber: data.vehicleNumber?.trim() || 'Pending RC',
          area: db.settings.operatingTown,
          pincode: data.pincode ?? '458883',
          isOnline: false,
          verificationStatus: 'pending',
          completedDeliveries: 0,
          totalEarnings: 0,
          incentiveBonus: 0,
          rating: 5.0,
          createdAt: new Date().toISOString(),
        });
        db.users
          .filter((u) => u.role === 'admin')
          .forEach((admin) =>
            pushNotification(db, admin.id, 'New Delivery Partner', `${data.name.trim()} applied as a delivery partner.`, dpId),
          );
      }

      const token = signToken(user);
      return { token, user: toSafeUser(user) };
    });
    res.status(201).json(result);
  } catch (error) {
    if (error instanceof Error && error.message === 'PHONE_EXISTS') {
      res.status(409).json({ error: 'An account with this mobile number already exists.' });
      return;
    }
    if (error instanceof Error && error.message === 'EMAIL_EXISTS') {
      res.status(409).json({ error: 'An account with this email already exists.' });
      return;
    }
    console.error('Registration error:', error);
    res.status(500).json({ error: 'Unable to create account right now.' });
  }
});

app.post('/api/auth/login', (req, res) => {
  const parsed = z
    .object({
      identifier: z.string().min(3),
      password: z.string().min(1),
    })
    .safeParse(req.body);

  if (!parsed.success) {
    res.status(400).json({ error: 'Please enter your phone/email and password.' });
    return;
  }
  const db = getDb();
  const ident = parsed.data.identifier.trim().toLowerCase();
  const user = db.users.find(
    (u) => u.phone === ident || (u.email && u.email.toLowerCase() === ident),
  );
  if (!user || !verifyPassword(parsed.data.password, user.passwordHash, user.passwordSalt)) {
    res.status(401).json({ error: 'Invalid credentials. Please try again.' });
    return;
  }
  if (!user.isActive) {
    res.status(403).json({ error: 'Account is disabled. Please contact support.' });
    return;
  }
  res.json({ token: signToken(user), user: toSafeUser(user) });
});

app.post('/api/auth/demo-login', (req, res) => {
  const parsed = z.object({ userId: z.string().min(1) }).safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid demo user selection.' });
    return;
  }
  const db = getDb();
  const user = db.users.find((u) => u.id === parsed.data.userId && u.isDemo);
  if (!user) {
    res.status(404).json({ error: 'Demo account not found.' });
    return;
  }
  res.json({ token: signToken(user), user: toSafeUser(user) });
});

app.get('/api/auth/me', requireAuth, (req: AuthRequest, res) => {
  const db = getDb();
  const user = db.users.find((u) => u.id === req.auth!.userId);
  if (!user) {
    res.status(404).json({ error: 'Account not found.' });
    return;
  }
  const customerProfile = db.customerProfiles.find((c) => c.userId === user.id) ?? null;
  const sellerProfile = db.sellerProfiles.find((s) => s.userId === user.id) ?? null;
  const shop = db.shops.find((s) => s.sellerUserId === user.id) ?? null;
  const deliveryPartner = db.deliveryPartners.find((p) => p.userId === user.id) ?? null;
  const addresses = db.addresses.filter((a) => a.userId === user.id);
  const notifications = db.notifications
    .filter((n) => n.userId === user.id)
    .slice(0, 20);

  res.json({
    user: toSafeUser(user),
    customerProfile,
    sellerProfile,
    shop,
    deliveryPartner,
    addresses,
    notifications,
  });
});

app.put('/api/auth/profile', requireAuth, async (req: AuthRequest, res) => {
  const parsed = z
    .object({
      name: z.string().min(2).max(80).optional(),
      email: z.string().email().optional().or(z.literal('')),
      preferredLanguage: z.enum(['en', 'hi']).optional(),
    })
    .safeParse(req.body);

  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid profile update.' });
    return;
  }
  const updated = await withTransaction((db) => {
    const user = db.users.find((u) => u.id === req.auth!.userId);
    if (!user) return null;
    if (parsed.data.name) user.name = parsed.data.name.trim();
    if (typeof parsed.data.email === 'string') {
      user.email = parsed.data.email.trim().toLowerCase() || undefined;
    }
    if (parsed.data.preferredLanguage) user.preferredLanguage = parsed.data.preferredLanguage;
    return toSafeUser(user);
  });
  if (!updated) {
    res.status(404).json({ error: 'Account not found.' });
    return;
  }
  res.json({ user: updated });
});

// ---------------------------------------------------------------------------
// Saved Addresses & Wishlist & Recently Viewed
// ---------------------------------------------------------------------------
app.get('/api/addresses', requireAuth, (req: AuthRequest, res) => {
  const db = getDb();
  res.json({ addresses: db.addresses.filter((a) => a.userId === req.auth!.userId) });
});

app.post('/api/addresses', requireAuth, async (req: AuthRequest, res) => {
  const parsed = z
    .object({
      label: z.string().min(1).max(30),
      recipientName: z.string().min(2).max(80),
      phone: phoneSchema,
      line1: z.string().min(3).max(200),
      landmark: z.string().max(120).optional(),
      villageOrTown: z.string().min(2).max(80),
      area: z.string().min(2).max(80),
      pincode: z.string().regex(/^\d{6}$/, 'Enter a valid 6-digit PIN code.'),
      isDefault: z.boolean().optional(),
    })
    .safeParse(req.body);

  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid address.' });
    return;
  }

  const address = await withTransaction((db) => {
    const userId = req.auth!.userId;
    const existing = db.addresses.filter((a) => a.userId === userId);
    const makeDefault = parsed.data.isDefault || existing.length === 0;
    if (makeDefault) {
      existing.forEach((a) => {
        a.isDefault = false;
      });
    }
    const created = {
      id: genId('addr'),
      userId,
      label: parsed.data.label.trim(),
      recipientName: parsed.data.recipientName.trim(),
      phone: parsed.data.phone,
      line1: parsed.data.line1.trim(),
      landmark: parsed.data.landmark?.trim(),
      villageOrTown: parsed.data.villageOrTown.trim(),
      area: parsed.data.area.trim(),
      pincode: parsed.data.pincode,
      isDefault: makeDefault,
      createdAt: new Date().toISOString(),
    };
    db.addresses.push(created);
    return created;
  });
  res.status(201).json({ address });
});

app.delete('/api/addresses/:id', requireAuth, async (req: AuthRequest, res) => {
  const deleted = await withTransaction((db) => {
    const idx = db.addresses.findIndex(
      (a) => a.id === req.params.id && a.userId === req.auth!.userId,
    );
    if (idx === -1) return false;
    db.addresses.splice(idx, 1);
    return true;
  });
  if (!deleted) {
    res.status(404).json({ error: 'Address not found.' });
    return;
  }
  res.json({ ok: true });
});

app.post('/api/wishlist/toggle', requireAuth, async (req: AuthRequest, res) => {
  const parsed = z.object({ shopProductId: z.string().min(1) }).safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid product.' });
    return;
  }
  const wishlist = await withTransaction((db) => {
    let profile = db.customerProfiles.find((c) => c.userId === req.auth!.userId);
    if (!profile) {
      profile = {
        userId: req.auth!.userId,
        wishlistShopProductIds: [],
        recentlyViewedShopProductIds: [],
      };
      db.customerProfiles.push(profile);
    }
    const id = parsed.data.shopProductId;
    const idx = profile.wishlistShopProductIds.indexOf(id);
    if (idx >= 0) profile.wishlistShopProductIds.splice(idx, 1);
    else profile.wishlistShopProductIds.push(id);
    return profile.wishlistShopProductIds;
  });
  res.json({ wishlist });
});

app.post('/api/notifications/read-all', requireAuth, async (req: AuthRequest, res) => {
  await withTransaction((db) => {
    db.notifications
      .filter((n) => n.userId === req.auth!.userId)
      .forEach((n) => {
        n.isRead = true;
      });
  });
  res.json({ ok: true });
});

// ---------------------------------------------------------------------------
// Public Catalog: Categories, Shops, Products, Reviews
// ---------------------------------------------------------------------------
app.get('/api/categories', (_req, res) => {
  res.json({ categories: marketplaceService.listCategories() });
});

app.get('/api/shops', (req, res) => {
  const pincode = typeof req.query.pincode === 'string' ? req.query.pincode.trim() : '';
  const categoryId = typeof req.query.categoryId === 'string' ? req.query.categoryId.trim() : '';
  const includeAll = req.query.includeAll === 'true';
  res.json({
    shops: marketplaceService.listShops({
      pincode: pincode || undefined,
      categoryId: categoryId || undefined,
      includeAll,
    }),
  });
});

app.get('/api/shops/:id', (req, res) => {
  const db = getDb();
  const shop = db.shops.find((s) => s.id === req.params.id);
  if (!shop) {
    res.status(404).json({ error: 'Shop not found.' });
    return;
  }
  const cat = db.categories.find((c) => c.id === shop.categoryId);
  const products = db.shopProducts
    .filter((sp) => sp.shopId === shop.id)
    .map((sp) => enrichShopProduct(db, sp))
    .filter(Boolean);
  const reviews = db.reviews
    .filter((r) => r.shopId === shop.id)
    .sort((a, b) => b.createdAt.localeCompare(a.createdAt));

  res.json({
    shop: {
      ...shop,
      categoryName: cat?.name ?? '',
      categoryNameHi: cat?.nameHi ?? '',
    },
    products,
    reviews,
  });
});

app.get('/api/products', (req, res) => {
  const products = marketplaceService.listProducts({
    search: typeof req.query.search === 'string' ? req.query.search : undefined,
    categoryId: typeof req.query.categoryId === 'string' ? req.query.categoryId : undefined,
    subcategoryId: typeof req.query.subcategoryId === 'string' ? req.query.subcategoryId : undefined,
    shopId: typeof req.query.shopId === 'string' ? req.query.shopId : undefined,
    pincode: typeof req.query.pincode === 'string' ? req.query.pincode : undefined,
    minPrice: req.query.minPrice ? Number(req.query.minPrice) : undefined,
    maxPrice: req.query.maxPrice ? Number(req.query.maxPrice) : undefined,
    inStockOnly: req.query.inStockOnly === 'true',
    section: typeof req.query.section === 'string' ? req.query.section : undefined,
    sort: typeof req.query.sort === 'string' ? req.query.sort : undefined,
  });
  res.json({ products });
});

app.get('/api/products/:shopProductId', optionalAuth, async (req: AuthRequest, res) => {
  const db = getDb();
  const sp = db.shopProducts.find((item) => item.id === req.params.shopProductId);
  if (!sp) {
    res.status(404).json({ error: 'Product not found.' });
    return;
  }
  const enriched = enrichShopProduct(db, sp);
  if (!enriched) {
    res.status(404).json({ error: 'Product listing unavailable.' });
    return;
  }
  const otherListings = db.shopProducts
    .filter((other) => other.masterProductId === sp.masterProductId && other.id !== sp.id && other.isAvailable)
    .map((other) => enrichShopProduct(db, other))
    .filter(Boolean);
  const reviews = db.reviews
    .filter((r) => r.masterProductId === sp.masterProductId || r.shopId === sp.shopId)
    .sort((a, b) => b.createdAt.localeCompare(a.createdAt))
    .slice(0, 12);

  if (req.auth) {
    await withTransaction((mutDb) => {
      const profile = mutDb.customerProfiles.find((c) => c.userId === req.auth!.userId);
      if (profile) {
        profile.recentlyViewedShopProductIds = [
          sp.id,
          ...profile.recentlyViewedShopProductIds.filter((id) => id !== sp.id),
        ].slice(0, 8);
      }
    });
  }

  res.json({ product: enriched, otherListings, reviews });
});

// ---------------------------------------------------------------------------
// Customer Checkout Preview, Multi-Shop Order Creation & Lifecycle
// ---------------------------------------------------------------------------
const cartItemSchema = z.object({
  shopProductId: z.string().min(1),
  quantity: z.number().int().min(1).max(50),
});

app.post('/api/orders/preview', (req, res) => {
  const parsed = z
    .object({
      items: z.array(cartItemSchema).min(1),
      pincode: z.string().regex(/^\d{6}$/),
      couponCode: z.string().optional(),
    })
    .safeParse(req.body);

  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid cart items or PIN code.' });
    return;
  }

  const db = getDb();
  const groups = new Map<
    string,
    {
      shopId: string;
      shopName: string;
      shopNameHi: string;
      prepTimeMinutes: number;
      subtotal: number;
      items: Array<{ shopProductId: string; name: string; quantity: number; unitPrice: number; lineTotal: number }>;
    }
  >();

  let itemsSubtotal = 0;
  for (const line of parsed.data.items) {
    const sp = db.shopProducts.find((p) => p.id === line.shopProductId);
    if (!sp || !sp.isAvailable) {
      res.status(400).json({ error: 'One or more items are no longer available.' });
      return;
    }
    if (sp.stock < line.quantity) {
      const master = db.products.find((m) => m.id === sp.masterProductId);
      res.status(400).json({ error: `Only ${sp.stock} left in stock for ${master?.name ?? 'item'}.` });
      return;
    }
    const shop = db.shops.find((s) => s.id === sp.shopId);
    const master = db.products.find((m) => m.id === sp.masterProductId);
    if (!shop || !master) continue;
    if (!shop.serviceablePincodes.includes(parsed.data.pincode)) {
      res.status(400).json({ error: `${shop.name} does not deliver to PIN ${parsed.data.pincode}.` });
      return;
    }
    const lineTotal = roundMoney(sp.sellingPrice * line.quantity);
    itemsSubtotal = roundMoney(itemsSubtotal + lineTotal);
    const existing = groups.get(shop.id) ?? {
      shopId: shop.id,
      shopName: shop.name,
      shopNameHi: shop.nameHi,
      prepTimeMinutes: shop.prepTimeMinutes,
      subtotal: 0,
      items: [],
    };
    existing.subtotal = roundMoney(existing.subtotal + lineTotal);
    existing.items.push({
      shopProductId: sp.id,
      name: master.name,
      quantity: line.quantity,
      unitPrice: sp.sellingPrice,
      lineTotal,
    });
    groups.set(shop.id, existing);
  }

  const deliveryInfo = resolveDeliveryFee(db, parsed.data.pincode, itemsSubtotal, groups.size);
  if (!deliveryInfo.isServiceable) {
    res.status(400).json({ error: `PIN code ${parsed.data.pincode} is outside our current delivery zone.` });
    return;
  }
  const couponResult = evaluateCoupon(db, parsed.data.couponCode, itemsSubtotal);
  const grandTotal = roundMoney(Math.max(0, itemsSubtotal - couponResult.discount + deliveryInfo.fee));

  res.json({
    shopGroups: Array.from(groups.values()),
    itemsSubtotal,
    deliveryFee: deliveryInfo.fee,
    areaName: deliveryInfo.areaName,
    freeDeliveryThreshold: db.settings.freeDeliveryThreshold,
    minimumOrderValue: db.settings.minimumOrderValue,
    meetsMinimum: itemsSubtotal >= db.settings.minimumOrderValue,
    couponApplied: couponResult.coupon?.code ?? null,
    couponDiscount: couponResult.discount,
    couponError: couponResult.error ?? null,
    grandTotal,
  });
});

app.post('/api/orders', requireAuth, async (req: AuthRequest, res) => {
  const parsed = z
    .object({
      items: z.array(cartItemSchema).min(1),
      address: z.object({
        label: z.string().min(1).max(30),
        recipientName: z.string().min(2).max(80),
        phone: phoneSchema,
        line1: z.string().min(3).max(200),
        landmark: z.string().max(120).optional(),
        villageOrTown: z.string().min(2).max(80),
        area: z.string().min(2).max(80),
        pincode: z.string().regex(/^\d{6}$/),
      }),
      deliverySlot: z.string().min(2).max(100),
      paymentMethod: z.enum(['COD', 'UPI', 'ONLINE']),
      couponCode: z.string().optional(),
      notes: z.string().max(300).optional(),
    })
    .safeParse(req.body);

  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Please check checkout details.' });
    return;
  }

  try {
    const orderResult = await withTransaction((db) => {
      const data = parsed.data;
      if (data.paymentMethod === 'COD' && !db.settings.codEnabled) {
        throw new Error('Cash on Delivery is currently disabled.');
      }
      if (data.paymentMethod === 'UPI' && !db.settings.upiEnabled) {
        throw new Error('UPI payment is currently disabled.');
      }
      if (data.paymentMethod === 'ONLINE' && !db.settings.onlinePaymentEnabled) {
        throw new Error('Online payment is currently disabled.');
      }

      const shopBuckets = new Map<
        string,
        Array<{ spId: string; masterId: string; name: string; nameHi: string; unit: string; qty: number; unitPrice: number; mrp: number; lineTotal: number }>
      >();

      let itemsSubtotal = 0;
      for (const line of data.items) {
        const sp = db.shopProducts.find((p) => p.id === line.shopProductId);
        if (!sp || !sp.isAvailable) {
          throw new Error('One or more selected items are unavailable.');
        }
        if (sp.stock < line.quantity) {
          const m = db.products.find((p) => p.id === sp.masterProductId);
          throw new Error(`Insufficient stock for ${m?.name ?? 'product'} (only ${sp.stock} left).`);
        }
        const shop = db.shops.find((s) => s.id === sp.shopId);
        const master = db.products.find((p) => p.id === sp.masterProductId);
        if (!shop || !master || shop.verificationStatus !== 'verified') {
          throw new Error('One of the shops is currently unavailable.');
        }
        if (!shop.serviceablePincodes.includes(data.address.pincode)) {
          throw new Error(`${shop.name} does not deliver to PIN ${data.address.pincode}.`);
        }
        // Deduct inventory atomically
        sp.stock -= line.quantity;
        sp.updatedAt = new Date().toISOString();

        const lineTotal = roundMoney(sp.sellingPrice * line.quantity);
        itemsSubtotal = roundMoney(itemsSubtotal + lineTotal);
        const bucket = shopBuckets.get(shop.id) ?? [];
        bucket.push({
          spId: sp.id,
          masterId: master.id,
          name: master.name,
          nameHi: master.nameHi,
          unit: master.unit,
          qty: line.quantity,
          unitPrice: sp.sellingPrice,
          mrp: sp.mrp,
          lineTotal,
        });
        shopBuckets.set(shop.id, bucket);
      }

      if (itemsSubtotal < db.settings.minimumOrderValue) {
        throw new Error(`Minimum order value is ₹${db.settings.minimumOrderValue}.`);
      }

      const deliveryInfo = resolveDeliveryFee(db, data.address.pincode, itemsSubtotal, shopBuckets.size);
      if (!deliveryInfo.isServiceable) {
        throw new Error(`PIN ${data.address.pincode} is not currently serviceable.`);
      }

      const couponEval = evaluateCoupon(db, data.couponCode, itemsSubtotal);
      if (data.couponCode && couponEval.error) {
        throw new Error(couponEval.error);
      }
      if (couponEval.coupon) {
        couponEval.coupon.usageCount += 1;
      }

      const grandTotal = roundMoney(Math.max(0, itemsSubtotal - couponEval.discount + deliveryInfo.fee));
      const orderSeq = 1004 + db.orders.length;
      const parentOrderId = genId('ord');
      const orderNumber = `LMO-${orderSeq}`;
      const nowIso = new Date().toISOString();

      const parentOrder = {
        id: parentOrderId,
        orderNumber,
        customerUserId: req.auth!.userId,
        addressSnapshot: data.address,
        deliverySlot: data.deliverySlot,
        paymentMethod: data.paymentMethod as PaymentMethod,
        paymentStatus: data.paymentMethod === 'COD' ? ('pending' as const) : ('paid' as const),
        couponCode: couponEval.coupon?.code,
        couponDiscount: couponEval.discount,
        itemsSubtotal,
        deliveryFeeTotal: deliveryInfo.fee,
        grandTotal,
        notes: data.notes?.trim(),
        createdAt: nowIso,
      };
      db.orders.unshift(parentOrder);

      // Record payment entry
      db.payments.unshift({
        id: genId('pay'),
        parentOrderId,
        customerUserId: req.auth!.userId,
        method: data.paymentMethod as PaymentMethod,
        amount: grandTotal,
        status: parentOrder.paymentStatus,
        referenceId: `${data.paymentMethod}-${orderNumber}-${Math.floor(1000 + Math.random() * 9000)}`,
        createdAt: nowIso,
        updatedAt: nowIso,
      });

      const createdSubOrders = [];
      let bucketIndex = 0;
      for (const [shopId, bucketItems] of shopBuckets.entries()) {
        const shop = db.shops.find((s) => s.id === shopId)!;
        const letter = String.fromCharCode(65 + bucketIndex);
        bucketIndex += 1;
        const subId = genId('sub');
        const subSubtotal = roundMoney(bucketItems.reduce((sum, i) => sum + i.lineTotal, 0));
        const shareRatio = itemsSubtotal > 0 ? subSubtotal / itemsSubtotal : 0;
        const couponShare = roundMoney(couponEval.discount * shareRatio);
        const subDeliveryFee = bucketIndex === 1 ? deliveryInfo.fee : 0;
        const firstMaster = db.products.find((p) => p.id === bucketItems[0].masterId);
        const commRate = resolveCommissionRate(db, shop, firstMaster);
        const commAmount = roundMoney((subSubtotal * commRate) / 100);
        const expectedSellerPayout = roundMoney(subSubtotal - commAmount);

        const subOrder = {
          id: subId,
          subOrderNumber: `${orderNumber}-${letter}`,
          parentOrderId,
          customerUserId: req.auth!.userId,
          shopId,
          status: 'Pending' as OrderStatus,
          deliveryOtp: genOtp4(),
          itemsSubtotal: subSubtotal,
          couponDiscountShare: couponShare,
          deliveryFee: subDeliveryFee,
          totalAmount: roundMoney(subSubtotal - couponShare + subDeliveryFee),
          commissionRate: commRate,
          commissionAmount: commAmount,
          expectedSellerPayout,
          partnerDeliveryPayout: db.settings.partnerBasePayoutPerDrop,
          estimatedDeliveryText: `Same-day · ${data.deliverySlot}`,
          timeline: [
            {
              status: 'Pending' as OrderStatus,
              note: 'Order placed and sent to shopkeeper for confirmation',
              actorRole: 'customer' as const,
              timestamp: nowIso,
            },
          ],
          createdAt: nowIso,
          updatedAt: nowIso,
        };
        db.subOrders.unshift(subOrder);
        createdSubOrders.push(enrichSubOrder(db, subOrder, true));

        for (const item of bucketItems) {
          db.orderItems.push({
            id: genId('oi'),
            parentOrderId,
            subOrderId: subId,
            shopProductId: item.spId,
            masterProductId: item.masterId,
            productName: item.name,
            productNameHi: item.nameHi,
            unit: item.unit,
            quantity: item.qty,
            unitPrice: item.unitPrice,
            mrp: item.mrp,
            lineTotal: item.lineTotal,
          });
        }

        // Projected commission record (finalized on delivery)
        db.commissions.unshift({
          id: genId('com'),
          subOrderId: subId,
          shopId,
          categoryId: firstMaster?.categoryId ?? shop.categoryId,
          orderSubtotal: subSubtotal,
          ratePercent: commRate,
          amount: commAmount,
          status: 'projected',
          createdAt: nowIso,
          updatedAt: nowIso,
        });

        pushNotification(
          db,
          shop.sellerUserId,
          `New Order ${subOrder.subOrderNumber}`,
          `Items worth ₹${subSubtotal.toFixed(0)} received. Expected payout after ${commRate}% commission: ₹${expectedSellerPayout.toFixed(2)}.`,
          subId,
        );
      }

      pushNotification(
        db,
        req.auth!.userId,
        `Order ${orderNumber} Placed`,
        `Split into ${createdSubOrders.length} shop order(s) for same-day delivery (${data.deliverySlot}).`,
        parentOrderId,
      );

      return { order: parentOrder, subOrders: createdSubOrders };
    });

    res.status(201).json(orderResult);
  } catch (error) {
    const msg = error instanceof Error ? error.message : 'Unable to place order.';
    res.status(400).json({ error: msg });
  }
});

app.get('/api/orders/my', requireAuth, (req: AuthRequest, res) => {
  const db = getDb();
  const orders = db.orders
    .filter((o) => o.customerUserId === req.auth!.userId)
    .map((o) => ({
      ...o,
      subOrders: db.subOrders
        .filter((s) => s.parentOrderId === o.id)
        .map((s) => enrichSubOrder(db, s, true)),
    }));
  res.json({ orders });
});

app.post('/api/sub-orders/:id/cancel', requireAuth, async (req: AuthRequest, res) => {
  const parsed = z.object({ reason: z.string().max(250).optional() }).safeParse(req.body);
  try {
    const updated = await withTransaction((db) => {
      const sub = db.subOrders.find((s) => s.id === req.params.id);
      if (!sub) throw new Error('Order not found.');
      if (sub.customerUserId !== req.auth!.userId && req.auth!.role !== 'admin') {
        throw new Error('FORBIDDEN');
      }
      if (!['Pending', 'Confirmed', 'Preparing'].includes(sub.status)) {
        throw new Error('Orders already dispatched cannot be cancelled directly.');
      }
      sub.status = 'Cancelled';
      sub.rejectReason = parsed.data?.reason || 'Cancelled by customer';
      sub.updatedAt = new Date().toISOString();
      sub.timeline.push({
        status: 'Cancelled',
        note: sub.rejectReason,
        actorRole: req.auth!.role,
        timestamp: sub.updatedAt,
      });

      // Restock items
      db.orderItems
        .filter((i) => i.subOrderId === sub.id)
        .forEach((item) => {
          const sp = db.shopProducts.find((p) => p.id === item.shopProductId);
          if (sp) sp.stock += item.quantity;
        });

      const com = db.commissions.find((c) => c.subOrderId === sub.id);
      if (com) {
        com.status = 'reversed';
        com.updatedAt = sub.updatedAt;
      }

      const shop = db.shops.find((s) => s.id === sub.shopId);
      if (shop) {
        pushNotification(db, shop.sellerUserId, `Order ${sub.subOrderNumber} Cancelled`, sub.rejectReason, sub.id);
      }
      return enrichSubOrder(db, sub, true);
    });
    res.json({ subOrder: updated });
  } catch (error) {
    if (error instanceof Error && error.message === 'FORBIDDEN') {
      res.status(403).json({ error: 'Not authorized to cancel this order.' });
      return;
    }
    res.status(400).json({ error: error instanceof Error ? error.message : 'Unable to cancel order.' });
  }
});

app.post('/api/sub-orders/:id/refund', requireAuth, async (req: AuthRequest, res) => {
  const parsed = z.object({ reason: z.string().min(5).max(300) }).safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Please explain the reason for refund (min 5 characters).' });
    return;
  }
  try {
    const refund = await withTransaction((db) => {
      const sub = db.subOrders.find((s) => s.id === req.params.id);
      if (!sub) throw new Error('Sub-order not found.');
      if (sub.customerUserId !== req.auth!.userId) throw new Error('FORBIDDEN');
      if (sub.status !== 'Delivered') {
        throw new Error('Refunds can only be requested for delivered orders.');
      }
      if (db.refunds.some((r) => r.subOrderId === sub.id)) {
        throw new Error('A refund request already exists for this order.');
      }
      const nowIso = new Date().toISOString();
      sub.status = 'Refund Initiated';
      sub.updatedAt = nowIso;
      sub.timeline.push({
        status: 'Refund Initiated',
        note: `Refund requested: ${parsed.data.reason}`,
        actorRole: 'customer',
        timestamp: nowIso,
      });
      const rec = {
        id: genId('ref'),
        subOrderId: sub.id,
        parentOrderId: sub.parentOrderId,
        customerUserId: req.auth!.userId,
        shopId: sub.shopId,
        amount: sub.itemsSubtotal,
        reason: parsed.data.reason.trim(),
        status: 'requested' as const,
        createdAt: nowIso,
        updatedAt: nowIso,
      };
      db.refunds.unshift(rec);
      db.users
        .filter((u) => u.role === 'admin')
        .forEach((a) => pushNotification(db, a.id, `Refund Request ${sub.subOrderNumber}`, `₹${rec.amount} requested: ${rec.reason}`, rec.id));
      return rec;
    });
    res.status(201).json({ refund });
  } catch (error) {
    if (error instanceof Error && error.message === 'FORBIDDEN') {
      res.status(403).json({ error: 'Not authorized.' });
      return;
    }
    res.status(400).json({ error: error instanceof Error ? error.message : 'Unable to request refund.' });
  }
});

app.post('/api/reviews', requireAuth, async (req: AuthRequest, res) => {
  const parsed = z
    .object({
      shopId: z.string().min(1),
      masterProductId: z.string().optional(),
      subOrderId: z.string().optional(),
      rating: z.number().int().min(1).max(5),
      comment: z.string().min(3).max(400),
    })
    .safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Please provide a rating (1-5) and brief comment.' });
    return;
  }
  const review = await withTransaction((db) => {
    const user = db.users.find((u) => u.id === req.auth!.userId);
    const shop = db.shops.find((s) => s.id === parsed.data.shopId);
    if (!shop) return null;
    const rev = {
      id: genId('rev'),
      shopId: shop.id,
      masterProductId: parsed.data.masterProductId,
      subOrderId: parsed.data.subOrderId,
      customerUserId: req.auth!.userId,
      customerName: user?.name ?? 'Customer',
      rating: parsed.data.rating,
      comment: parsed.data.comment.trim(),
      createdAt: new Date().toISOString(),
    };
    db.reviews.unshift(rev);
    // Recalculate shop average rating
    const shopReviews = db.reviews.filter((r) => r.shopId === shop.id);
    shop.reviewCount = shopReviews.length;
    shop.rating = roundMoney(shopReviews.reduce((s, r) => s + r.rating, 0) / shopReviews.length);
    return rev;
  });
  if (!review) {
    res.status(404).json({ error: 'Shop not found.' });
    return;
  }
  res.status(201).json({ review });
});

app.get('/api/support-tickets', requireAuth, (req: AuthRequest, res) => {
  const db = getDb();
  const tickets =
    req.auth!.role === 'admin'
      ? db.supportTickets
      : db.supportTickets.filter((t) => t.userId === req.auth!.userId);
  res.json({ tickets });
});

app.post('/api/support-tickets', requireAuth, async (req: AuthRequest, res) => {
  const parsed = z
    .object({
      subject: z.string().min(3).max(120),
      message: z.string().min(6).max(600),
      relatedOrderNumber: z.string().max(40).optional(),
    })
    .safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Please fill subject and message.' });
    return;
  }
  const ticket = await withTransaction((db) => {
    const user = db.users.find((u) => u.id === req.auth!.userId);
    const nowIso = new Date().toISOString();
    const created = {
      id: genId('tkt'),
      userId: req.auth!.userId,
      userRole: req.auth!.role,
      userName: user?.name ?? 'User',
      subject: parsed.data.subject.trim(),
      message: parsed.data.message.trim(),
      relatedOrderNumber: parsed.data.relatedOrderNumber?.trim(),
      status: 'open' as const,
      createdAt: nowIso,
      updatedAt: nowIso,
    };
    db.supportTickets.unshift(created);
    return created;
  });
  res.status(201).json({ ticket });
});

// ---------------------------------------------------------------------------
// Shopkeeper Dashboard APIs
// ---------------------------------------------------------------------------
function getSellerShop(db: ReturnType<typeof getDb>, userId: string) {
  return db.shops.find((s) => s.sellerUserId === userId);
}

app.get('/api/seller/overview', requireAuth, requireRole('seller'), (req: AuthRequest, res) => {
  const db = getDb();
  const shop = getSellerShop(db, req.auth!.userId);
  if (!shop) {
    res.status(404).json({ error: 'Shop profile not found for this account.' });
    return;
  }
  const sellerProfile = db.sellerProfiles.find((s) => s.userId === req.auth!.userId);
  const subOrders = db.subOrders.filter((s) => s.shopId === shop.id);
  const delivered = subOrders.filter((s) => s.status === 'Delivered');
  const pending = subOrders.filter((s) => ['Pending', 'Confirmed', 'Preparing'].includes(s.status));
  const grossSales = roundMoney(delivered.reduce((sum, s) => sum + s.itemsSubtotal, 0));
  const totalCommission = roundMoney(delivered.reduce((sum, s) => sum + s.commissionAmount, 0));
  const netEarnings = roundMoney(delivered.reduce((sum, s) => sum + s.expectedSellerPayout, 0));
  const listings = db.shopProducts.filter((sp) => sp.shopId === shop.id);
  const lowStockCount = listings.filter((sp) => sp.stock <= sp.lowStockThreshold).length;
  const settlements = db.settlements.filter((s) => s.shopId === shop.id);
  const paidSettlements = roundMoney(settlements.filter((s) => s.status === 'paid').reduce((sum, s) => sum + s.netPayout, 0));
  const eligibleSettlements = roundMoney(settlements.filter((s) => s.status === 'eligible').reduce((sum, s) => sum + s.netPayout, 0));
  const reviews = db.reviews.filter((r) => r.shopId === shop.id);
  const effectiveCommissionRate = resolveCommissionRate(db, shop);

  res.json({
    shop,
    sellerProfile,
    effectiveCommissionRate,
    metrics: {
      totalListings: listings.length,
      lowStockCount,
      totalOrders: subOrders.length,
      pendingOrders: pending.length,
      deliveredOrders: delivered.length,
      grossSales,
      totalCommission,
      netEarnings,
      paidSettlements,
      eligibleSettlements,
    },
    settlements,
    reviews,
  });
});

app.put('/api/seller/shop', requireAuth, requireRole('seller'), async (req: AuthRequest, res) => {
  const parsed = z
    .object({
      name: z.string().min(2).max(100).optional(),
      nameHi: z.string().min(1).max(100).optional(),
      description: z.string().max(400).optional(),
      descriptionHi: z.string().max(400).optional(),
      address: z.string().max(200).optional(),
      phone: phoneSchema.optional(),
      openingTime: z.string().regex(/^\d{2}:\d{2}$/).optional(),
      closingTime: z.string().regex(/^\d{2}:\d{2}$/).optional(),
      deliveryRadiusKm: z.number().min(1).max(50).optional(),
      prepTimeMinutes: z.number().int().min(10).max(180).optional(),
      isOpen: z.boolean().optional(),
      serviceablePincodes: z.array(z.string().regex(/^\d{6}$/)).optional(),
    })
    .safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid shop settings.' });
    return;
  }
  const shop = await withTransaction((db) => {
    const s = getSellerShop(db, req.auth!.userId);
    if (!s) return null;
    Object.assign(s, parsed.data);
    return s;
  });
  if (!shop) {
    res.status(404).json({ error: 'Shop not found.' });
    return;
  }
  res.json({ shop });
});

app.get('/api/seller/catalog/master', requireAuth, requireRole('seller', 'admin'), (_req, res) => {
  const db = getDb();
  res.json({ products: db.products });
});

app.get('/api/seller/products', requireAuth, requireRole('seller'), (req: AuthRequest, res) => {
  const db = getDb();
  const shop = getSellerShop(db, req.auth!.userId);
  if (!shop) {
    res.status(404).json({ error: 'Shop not found.' });
    return;
  }
  const products = db.shopProducts
    .filter((sp) => sp.shopId === shop.id)
    .map((sp) => enrichShopProduct(db, sp))
    .filter(Boolean);
  res.json({ products });
});

app.post('/api/seller/products', requireAuth, requireRole('seller'), async (req: AuthRequest, res) => {
  const parsed = z
    .object({
      masterProductId: z.string().optional(),
      // Fields if creating a new master product
      name: z.string().min(2).max(120).optional(),
      nameHi: z.string().max(120).optional(),
      brand: z.string().max(60).optional(),
      sku: z.string().max(40).optional(),
      categoryId: z.string().optional(),
      subcategoryId: z.string().optional(),
      description: z.string().max(500).optional(),
      unit: z.string().max(40).optional(),
      // Shop listing fields
      mrp: z.number().positive(),
      sellingPrice: z.number().positive(),
      stock: z.number().int().min(0),
      lowStockThreshold: z.number().int().min(0).optional(),
      isAvailable: z.boolean().optional(),
      isTodayOffer: z.boolean().optional(),
      discountLabel: z.string().max(30).optional(),
    })
    .safeParse(req.body);

  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid product details.' });
    return;
  }
  if (parsed.data.sellingPrice > parsed.data.mrp) {
    res.status(400).json({ error: 'Selling price cannot exceed MRP.' });
    return;
  }

  try {
    const created = await withTransaction((db) => {
      const shop = getSellerShop(db, req.auth!.userId);
      if (!shop) throw new Error('Shop not found.');
      let masterId = parsed.data.masterProductId;
      if (!masterId) {
        if (!parsed.data.name || !parsed.data.categoryId) {
          throw new Error('Provide product name and category.');
        }
        const subCat =
          parsed.data.subcategoryId ||
          db.subcategories.find((s) => s.categoryId === parsed.data.categoryId)?.id ||
          'sub-staples';
        const master = {
          id: genId('mp'),
          sku: parsed.data.sku?.trim().toUpperCase() || `SKU-${Math.floor(10000 + Math.random() * 90000)}`,
          name: parsed.data.name.trim(),
          nameHi: parsed.data.nameHi?.trim() || parsed.data.name.trim(),
          brand: parsed.data.brand?.trim() || shop.name,
          categoryId: parsed.data.categoryId,
          subcategoryId: subCat,
          description: parsed.data.description?.trim() || 'Fresh local store product.',
          descriptionHi: parsed.data.description?.trim() || 'स्थानीय दुकान का उत्पाद।',
          unit: parsed.data.unit?.trim() || '1 unit',
          isApproved: true,
          createdBy: 'seller' as const,
          createdAt: new Date().toISOString(),
        };
        db.products.unshift(master);
        masterId = master.id;
      }

      if (db.shopProducts.some((sp) => sp.shopId === shop.id && sp.masterProductId === masterId)) {
        throw new Error('This product is already listed in your shop. Edit its price or stock instead.');
      }

      const sp = {
        id: genId('sp'),
        shopId: shop.id,
        masterProductId: masterId,
        mrp: roundMoney(parsed.data.mrp),
        sellingPrice: roundMoney(parsed.data.sellingPrice),
        stock: parsed.data.stock,
        lowStockThreshold: parsed.data.lowStockThreshold ?? 5,
        isAvailable: parsed.data.isAvailable ?? true,
        isBestSeller: false,
        isTodayOffer: parsed.data.isTodayOffer ?? false,
        isNewlyAdded: true,
        isSponsored: false,
        onboardingMethod: 'self-service' as const,
        discountLabel: parsed.data.discountLabel?.trim() || (parsed.data.sellingPrice < parsed.data.mrp ? `${Math.round((1 - parsed.data.sellingPrice / parsed.data.mrp) * 100)}% off` : undefined),
        rating: 5.0,
        reviewCount: 0,
        updatedAt: new Date().toISOString(),
      };
      db.shopProducts.unshift(sp);
      return enrichShopProduct(db, sp);
    });
    res.status(201).json({ product: created });
  } catch (error) {
    res.status(400).json({ error: error instanceof Error ? error.message : 'Unable to add product.' });
  }
});

app.put('/api/seller/products/:id', requireAuth, requireRole('seller'), async (req: AuthRequest, res) => {
  const parsed = z
    .object({
      mrp: z.number().positive().optional(),
      sellingPrice: z.number().positive().optional(),
      stock: z.number().int().min(0).optional(),
      isAvailable: z.boolean().optional(),
      isTodayOffer: z.boolean().optional(),
      discountLabel: z.string().max(30).optional(),
    })
    .safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid product update.' });
    return;
  }
  try {
    const updated = await withTransaction((db) => {
      const shop = getSellerShop(db, req.auth!.userId);
      const sp = db.shopProducts.find((p) => p.id === req.params.id && p.shopId === shop?.id);
      if (!sp) return null;
      const nextMrp = parsed.data.mrp ?? sp.mrp;
      const nextPrice = parsed.data.sellingPrice ?? sp.sellingPrice;
      if (nextPrice > nextMrp) throw new Error('Selling price cannot exceed MRP.');
      sp.mrp = roundMoney(nextMrp);
      sp.sellingPrice = roundMoney(nextPrice);
      if (typeof parsed.data.stock === 'number') sp.stock = parsed.data.stock;
      if (typeof parsed.data.isAvailable === 'boolean') sp.isAvailable = parsed.data.isAvailable;
      if (typeof parsed.data.isTodayOffer === 'boolean') sp.isTodayOffer = parsed.data.isTodayOffer;
      if (typeof parsed.data.discountLabel === 'string') sp.discountLabel = parsed.data.discountLabel.trim() || undefined;
      sp.updatedAt = new Date().toISOString();
      return enrichShopProduct(db, sp);
    });
    if (!updated) {
      res.status(404).json({ error: 'Product listing not found.' });
      return;
    }
    res.json({ product: updated });
  } catch (error) {
    res.status(400).json({ error: error instanceof Error ? error.message : 'Unable to update listing.' });
  }
});

app.delete('/api/seller/products/:id', requireAuth, requireRole('seller'), async (req: AuthRequest, res) => {
  const removed = await withTransaction((db) => {
    const shop = getSellerShop(db, req.auth!.userId);
    const idx = db.shopProducts.findIndex((p) => p.id === req.params.id && p.shopId === shop?.id);
    if (idx === -1) return false;
    db.shopProducts.splice(idx, 1);
    return true;
  });
  if (!removed) {
    res.status(404).json({ error: 'Listing not found.' });
    return;
  }
  res.json({ ok: true });
});

app.post('/api/seller/products/bulk-csv', requireAuth, requireRole('seller'), async (req: AuthRequest, res) => {
  const parsed = z.object({ csvText: z.string().min(10).max(150000) }).safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Please paste or upload a valid CSV file with header row.' });
    return;
  }
  const rows = parseSimpleCsv(parsed.data.csvText);
  if (rows.length === 0) {
    res.status(400).json({ error: 'No product rows found in CSV. Expected columns: name,brand,category,unit,mrp,price,stock' });
    return;
  }
  const summary = await withTransaction((db) => {
    const shop = getSellerShop(db, req.auth!.userId);
    if (!shop) throw new Error('Shop not found.');
    let imported = 0;
    const errors: string[] = [];
    rows.slice(0, 100).forEach((row, idx) => {
      const name = row['name'] || row['product_name'] || '';
      const mrp = Number(row['mrp']);
      const price = Number(row['price'] || row['selling_price']);
      const stock = Number(row['stock'] || '0');
      if (!name || !Number.isFinite(mrp) || mrp <= 0 || !Number.isFinite(price) || price <= 0 || price > mrp) {
        errors.push(`Row ${idx + 2}: invalid name/MRP/selling price.`);
        return;
      }
      const catQuery = (row['category'] || '').toLowerCase();
      const cat =
        db.categories.find(
          (c) => c.id === row['category'] || c.name.toLowerCase().includes(catQuery) || c.slug.includes(catQuery),
        ) ?? db.categories.find((c) => c.id === shop.categoryId)!;
      const sub = db.subcategories.find((s) => s.categoryId === cat.id) ?? db.subcategories[0];

      const sku = (row['sku'] || `CSV-${shop.id.slice(-3)}-${Date.now().toString(36)}-${idx}`).toUpperCase();
      let master = db.products.find((p) => p.sku.toUpperCase() === sku || p.name.toLowerCase() === name.toLowerCase());
      if (!master) {
        master = {
          id: genId('mp'),
          sku,
          name: name.slice(0, 120),
          nameHi: (row['name_hi'] || name).slice(0, 120),
          brand: (row['brand'] || shop.name).slice(0, 60),
          categoryId: cat.id,
          subcategoryId: sub.id,
          description: (row['description'] || 'Imported via shop CSV catalog upload.').slice(0, 400),
          descriptionHi: (row['description'] || 'दुकान के सीएसवी कैटलॉग से जोड़ा गया उत्पाद।').slice(0, 400),
          unit: (row['unit'] || '1 unit').slice(0, 40),
          isApproved: true,
          createdBy: 'seller',
          createdAt: new Date().toISOString(),
        };
        db.products.unshift(master);
      }
      const existing = db.shopProducts.find((sp) => sp.shopId === shop.id && sp.masterProductId === master!.id);
      if (existing) {
        existing.mrp = roundMoney(mrp);
        existing.sellingPrice = roundMoney(price);
        existing.stock = Math.max(0, Math.floor(stock));
        existing.updatedAt = new Date().toISOString();
      } else {
        db.shopProducts.unshift({
          id: genId('sp'),
          shopId: shop.id,
          masterProductId: master.id,
          mrp: roundMoney(mrp),
          sellingPrice: roundMoney(price),
          stock: Math.max(0, Math.floor(stock)),
          lowStockThreshold: 5,
          isAvailable: true,
          isBestSeller: false,
          isTodayOffer: price < mrp,
          isNewlyAdded: true,
          isSponsored: false,
          onboardingMethod: 'self-service',
          discountLabel: price < mrp ? `${Math.round((1 - price / mrp) * 100)}% off` : undefined,
          rating: 5.0,
          reviewCount: 0,
          updatedAt: new Date().toISOString(),
        });
      }
      imported += 1;
    });
    return { imported, errors };
  });
  res.json(summary);
});

app.get('/api/seller/orders', requireAuth, requireRole('seller'), (req: AuthRequest, res) => {
  const db = getDb();
  const shop = getSellerShop(db, req.auth!.userId);
  if (!shop) {
    res.status(404).json({ error: 'Shop not found.' });
    return;
  }
  const orders = db.subOrders
    .filter((s) => s.shopId === shop.id)
    .sort((a, b) => b.createdAt.localeCompare(a.createdAt))
    .map((s) => enrichSubOrder(db, s, false)); // Hide customer delivery OTP from seller
  res.json({ orders });
});

app.patch('/api/seller/orders/:subOrderId/status', requireAuth, requireRole('seller'), async (req: AuthRequest, res) => {
  const parsed = z
    .object({
      status: z.enum(['Confirmed', 'Preparing', 'Ready for Pickup', 'Cancelled']),
      note: z.string().max(250).optional(),
    })
    .safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid status transition.' });
    return;
  }
  try {
    const updated = await withTransaction((db) => {
      const shop = getSellerShop(db, req.auth!.userId);
      const sub = db.subOrders.find((s) => s.id === req.params.subOrderId && s.shopId === shop?.id);
      if (!sub || !shop) throw new Error('Order not found.');
      const allowed: Record<string, OrderStatus[]> = {
        Pending: ['Confirmed', 'Cancelled'],
        Confirmed: ['Preparing', 'Ready for Pickup', 'Cancelled'],
        Preparing: ['Ready for Pickup', 'Cancelled'],
      };
      if (!allowed[sub.status]?.includes(parsed.data.status)) {
        throw new Error(`Cannot move order from ${sub.status} to ${parsed.data.status}.`);
      }
      const nowIso = new Date().toISOString();
      sub.status = parsed.data.status;
      sub.updatedAt = nowIso;
      const defaultNote =
        parsed.data.status === 'Confirmed'
          ? `Confirmed by ${shop.name}. Expected payout ₹${sub.expectedSellerPayout.toFixed(2)}.`
          : parsed.data.status === 'Cancelled'
            ? 'Rejected/cancelled by shopkeeper.'
            : `Order marked ${parsed.data.status} by shopkeeper.`;
      sub.timeline.push({
        status: parsed.data.status,
        note: parsed.data.note?.trim() || defaultNote,
        actorRole: 'seller',
        timestamp: nowIso,
      });

      if (parsed.data.status === 'Cancelled') {
        sub.rejectReason = parsed.data.note?.trim() || 'Item out of stock at shop';
        db.orderItems
          .filter((i) => i.subOrderId === sub.id)
          .forEach((item) => {
            const sp = db.shopProducts.find((p) => p.id === item.shopProductId);
            if (sp) sp.stock += item.quantity;
          });
        const com = db.commissions.find((c) => c.subOrderId === sub.id);
        if (com) {
          com.status = 'reversed';
          com.updatedAt = nowIso;
        }
      }
      if (parsed.data.status === 'Ready for Pickup') {
        db.users
          .filter((u) => u.role === 'admin')
          .forEach((a) => pushNotification(db, a.id, `Ready for Pickup: ${sub.subOrderNumber}`, `${shop.name} has packed the order for dispatch.`, sub.id));
      }
      pushNotification(db, sub.customerUserId, `Order ${sub.subOrderNumber}: ${parsed.data.status}`, parsed.data.note?.trim() || defaultNote, sub.id);
      return enrichSubOrder(db, sub, false);
    });
    res.json({ subOrder: updated });
  } catch (error) {
    res.status(400).json({ error: error instanceof Error ? error.message : 'Unable to update order.' });
  }
});

// ---------------------------------------------------------------------------
// Delivery Partner Dashboard APIs
// ---------------------------------------------------------------------------
function getPartner(db: ReturnType<typeof getDb>, userId: string) {
  return db.deliveryPartners.find((p) => p.userId === userId);
}

app.get('/api/delivery/overview', requireAuth, requireRole('delivery'), (req: AuthRequest, res) => {
  const db = getDb();
  const partner = getPartner(db, req.auth!.userId);
  if (!partner) {
    res.status(404).json({ error: 'Delivery partner profile not found.' });
    return;
  }
  const myDeliveries = db.deliveries.filter((d) => d.deliveryPartnerId === partner.id);
  const completedToday = myDeliveries.filter(
    (d) => d.status === 'delivered' && d.deliveredAt && new Date(d.deliveredAt).toDateString() === new Date().toDateString(),
  );
  const activeAssignments = db.subOrders
    .filter((s) => s.deliveryPartnerId === partner.id && ['Assigned', 'Picked Up', 'Out for Delivery'].includes(s.status))
    .map((s) => enrichSubOrder(db, s, false));
  const openPool = partner.verificationStatus === 'verified'
    ? db.subOrders
        .filter((s) => s.status === 'Ready for Pickup' && !s.deliveryPartnerId)
        .map((s) => enrichSubOrder(db, s, false))
    : [];
  const completedHistory = db.subOrders
    .filter((s) => s.deliveryPartnerId === partner.id && s.status === 'Delivered')
    .map((s) => enrichSubOrder(db, s, false));

  res.json({
    partner,
    metrics: {
      todayDeliveries: completedToday.length,
      todayEarnings: roundMoney(completedToday.reduce((sum, d) => sum + d.partnerEarning, 0)),
      activeCount: activeAssignments.length,
      availableNearbyCount: openPool.length,
      completedTotal: partner.completedDeliveries,
      totalEarnings: partner.totalEarnings,
      incentiveBonus: partner.incentiveBonus,
    },
    activeAssignments,
    openPool,
    completedHistory,
  });
});

app.patch('/api/delivery/availability', requireAuth, requireRole('delivery'), async (req: AuthRequest, res) => {
  const parsed = z.object({ isOnline: z.boolean() }).safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid toggle value.' });
    return;
  }
  const partner = await withTransaction((db) => {
    const p = getPartner(db, req.auth!.userId);
    if (!p) return null;
    if (p.verificationStatus !== 'verified' && parsed.data.isOnline) {
      throw new Error('Account awaits admin verification before going online.');
    }
    p.isOnline = parsed.data.isOnline;
    return p;
  });
  if (!partner) {
    res.status(404).json({ error: 'Partner profile not found.' });
    return;
  }
  res.json({ partner });
});

app.post('/api/delivery/assignments/:subOrderId/respond', requireAuth, requireRole('delivery'), async (req: AuthRequest, res) => {
  const parsed = z.object({ action: z.enum(['accept', 'reject']) }).safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid action.' });
    return;
  }
  try {
    const result = await withTransaction((db) => {
      const partner = getPartner(db, req.auth!.userId);
      if (!partner || partner.verificationStatus !== 'verified') {
        throw new Error('Partner account must be verified first.');
      }
      const sub = db.subOrders.find((s) => s.id === req.params.subOrderId);
      if (!sub) throw new Error('Order not found.');
      const nowIso = new Date().toISOString();

      if (parsed.data.action === 'accept') {
        if (sub.deliveryPartnerId && sub.deliveryPartnerId !== partner.id) {
          throw new Error('Order already assigned to another partner.');
        }
        sub.deliveryPartnerId = partner.id;
        sub.status = 'Assigned';
        sub.updatedAt = nowIso;
        sub.timeline.push({
          status: 'Assigned',
          note: `Accepted by delivery partner ${partner.name}`,
          actorRole: 'delivery',
          timestamp: nowIso,
        });
        const existingDel = db.deliveries.find((d) => d.subOrderId === sub.id && d.deliveryPartnerId === partner.id);
        if (existingDel) {
          existingDel.status = 'accepted';
          existingDel.acceptedAt = nowIso;
        } else {
          db.deliveries.unshift({
            id: genId('del'),
            subOrderId: sub.id,
            deliveryPartnerId: partner.id,
            status: 'accepted',
            assignedAt: nowIso,
            acceptedAt: nowIso,
            partnerEarning: sub.partnerDeliveryPayout,
          });
        }
        return enrichSubOrder(db, sub, false);
      } else {
        if (sub.deliveryPartnerId === partner.id && sub.status === 'Assigned') {
          sub.deliveryPartnerId = undefined;
          sub.status = 'Ready for Pickup';
          sub.updatedAt = nowIso;
          sub.timeline.push({
            status: 'Ready for Pickup',
            note: `Declined by ${partner.name}; returned to dispatch pool`,
            actorRole: 'delivery',
            timestamp: nowIso,
          });
        }
        return enrichSubOrder(db, sub, false);
      }
    });
    res.json({ subOrder: result });
  } catch (error) {
    res.status(400).json({ error: error instanceof Error ? error.message : 'Unable to respond to delivery.' });
  }
});

app.post('/api/delivery/assignments/:subOrderId/pickup', requireAuth, requireRole('delivery'), async (req: AuthRequest, res) => {
  try {
    const result = await withTransaction((db) => {
      const partner = getPartner(db, req.auth!.userId);
      const sub = db.subOrders.find((s) => s.id === req.params.subOrderId && s.deliveryPartnerId === partner?.id);
      if (!sub || !partner) throw new Error('Assignment not found.');
      if (!['Assigned', 'Picked Up'].includes(sub.status)) {
        throw new Error('Order cannot be marked picked up right now.');
      }
      const nowIso = new Date().toISOString();
      sub.status = 'Out for Delivery';
      sub.updatedAt = nowIso;
      sub.timeline.push({
        status: 'Picked Up',
        note: `Picked up from shop by ${partner.name}`,
        actorRole: 'delivery',
        timestamp: nowIso,
      });
      sub.timeline.push({
        status: 'Out for Delivery',
        note: 'On the way to customer address',
        actorRole: 'delivery',
        timestamp: nowIso,
      });
      const del = db.deliveries.find((d) => d.subOrderId === sub.id && d.deliveryPartnerId === partner.id);
      if (del) {
        del.status = 'picked_up';
        del.pickedUpAt = nowIso;
      }
      pushNotification(db, sub.customerUserId, `Out for Delivery: ${sub.subOrderNumber}`, `${partner.name} is on the way. Share your 4-digit delivery OTP at handover.`, sub.id);
      return enrichSubOrder(db, sub, false);
    });
    res.json({ subOrder: result });
  } catch (error) {
    res.status(400).json({ error: error instanceof Error ? error.message : 'Unable to confirm pickup.' });
  }
});

app.post('/api/delivery/assignments/:subOrderId/deliver', requireAuth, requireRole('delivery'), async (req: AuthRequest, res) => {
  const parsed = z.object({ otp: z.string().regex(/^\d{4}$/, 'Enter the 4-digit delivery OTP.') }).safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid OTP.' });
    return;
  }
  try {
    const result = await withTransaction((db) => {
      const partner = getPartner(db, req.auth!.userId);
      const sub = db.subOrders.find((s) => s.id === req.params.subOrderId && s.deliveryPartnerId === partner?.id);
      if (!sub || !partner) throw new Error('Assignment not found.');
      if (sub.status !== 'Out for Delivery' && sub.status !== 'Picked Up') {
        throw new Error('Confirm pickup from the shop before completing delivery.');
      }
      if (sub.deliveryOtp !== parsed.data.otp.trim()) {
        throw new Error('Incorrect delivery OTP. Ask the customer for the 4-digit code shown in My Orders.');
      }
      const nowIso = new Date().toISOString();
      sub.status = 'Delivered';
      sub.estimatedDeliveryText = 'Delivered with OTP verification';
      sub.updatedAt = nowIso;
      sub.timeline.push({
        status: 'Delivered',
        note: `Verified with customer OTP and delivered by ${partner.name}`,
        actorRole: 'delivery',
        timestamp: nowIso,
      });

      const del = db.deliveries.find((d) => d.subOrderId === sub.id && d.deliveryPartnerId === partner.id);
      if (del) {
        del.status = 'delivered';
        del.deliveredAt = nowIso;
      }
      partner.completedDeliveries += 1;
      partner.totalEarnings = roundMoney(partner.totalEarnings + sub.partnerDeliveryPayout);

      // Finalize commission & create eligible seller settlement record
      const com = db.commissions.find((c) => c.subOrderId === sub.id);
      if (com) {
        com.status = 'earned';
        com.updatedAt = nowIso;
      }
      if (!db.settlements.some((s) => s.subOrderId === sub.id)) {
        db.settlements.unshift({
          id: genId('set'),
          subOrderId: sub.id,
          shopId: sub.shopId,
          grossAmount: sub.itemsSubtotal,
          commissionAmount: sub.commissionAmount,
          netPayout: sub.expectedSellerPayout,
          status: 'eligible',
          createdAt: nowIso,
        });
      }
      // Mark COD parent payment paid if all sub-orders are delivered
      const parent = db.orders.find((o) => o.id === sub.parentOrderId);
      if (parent && parent.paymentMethod === 'COD') {
        const siblings = db.subOrders.filter((s) => s.parentOrderId === parent.id);
        if (siblings.every((s) => s.status === 'Delivered' || s.status === 'Cancelled')) {
          parent.paymentStatus = 'paid';
          const pay = db.payments.find((p) => p.parentOrderId === parent.id);
          if (pay) {
            pay.status = 'paid';
            pay.updatedAt = nowIso;
          }
        }
      }

      pushNotification(db, sub.customerUserId, `Delivered: ${sub.subOrderNumber}`, 'Your order has been delivered. Rate your experience!', sub.id);
      const shop = db.shops.find((s) => s.id === sub.shopId);
      if (shop) {
        pushNotification(db, shop.sellerUserId, `Settled Eligible: ${sub.subOrderNumber}`, `Delivered! Net payout ₹${sub.expectedSellerPayout.toFixed(2)} is now eligible for settlement.`, sub.id);
      }
      return enrichSubOrder(db, sub, false);
    });
    res.json({ subOrder: result });
  } catch (error) {
    res.status(400).json({ error: error instanceof Error ? error.message : 'Unable to complete delivery.' });
  }
});

// ---------------------------------------------------------------------------
// Admin Dashboard APIs
// ---------------------------------------------------------------------------
app.get('/api/admin/overview', requireAuth, requireRole('admin'), (_req, res) => {
  const db = getDb();
  const nowMs = Date.now();
  const dayMs = 24 * 3600 * 1000;

  const validSubs = db.subOrders.filter((s) => s.status !== 'Cancelled' && s.status !== 'Refunded');
  const dailyGmv = roundMoney(validSubs.filter((s) => nowMs - new Date(s.createdAt).getTime() <= dayMs).reduce((a, b) => a + b.itemsSubtotal, 0));
  const weeklyGmv = roundMoney(validSubs.filter((s) => nowMs - new Date(s.createdAt).getTime() <= 7 * dayMs).reduce((a, b) => a + b.itemsSubtotal, 0));
  const monthlyGmv = roundMoney(validSubs.filter((s) => nowMs - new Date(s.createdAt).getTime() <= 30 * dayMs).reduce((a, b) => a + b.itemsSubtotal, 0));

  const commissionRevenue = roundMoney(
    db.commissions.filter((c) => c.status === 'earned').reduce((sum, c) => sum + c.amount, 0),
  );
  const projectedCommission = roundMoney(
    db.commissions.filter((c) => c.status === 'projected').reduce((sum, c) => sum + c.amount, 0),
  );
  const deliveryFeeRevenue = roundMoney(
    db.orders.filter((o) => o.paymentStatus !== 'refunded').reduce((sum, o) => sum + o.deliveryFeeTotal, 0),
  );

  // Category revenue breakdown for chart
  const categoryBreakdown = db.categories.map((cat) => {
    const catCommissions = db.commissions.filter((c) => c.categoryId === cat.id && c.status !== 'reversed');
    return {
      categoryId: cat.id,
      name: cat.name,
      commissionRate: cat.commissionRate,
      gmv: roundMoney(catCommissions.reduce((sum, c) => sum + c.orderSubtotal, 0)),
      commission: roundMoney(catCommissions.reduce((sum, c) => sum + c.amount, 0)),
    };
  });

  res.json({
    kpis: {
      totalCustomers: db.users.filter((u) => u.role === 'customer').length,
      totalShops: db.shops.length,
      activeShops: db.shops.filter((s) => s.verificationStatus === 'verified' && s.isOpen).length,
      pendingShops: db.shops.filter((s) => s.verificationStatus === 'pending').length,
      totalProducts: db.shopProducts.length,
      totalPartners: db.deliveryPartners.length,
      onlinePartners: db.deliveryPartners.filter((p) => p.isOnline && p.verificationStatus === 'verified').length,
      totalOrders: db.subOrders.length,
      pendingOrders: db.subOrders.filter((s) => ['Pending', 'Confirmed', 'Preparing', 'Ready for Pickup'].includes(s.status)).length,
      cancelledOrders: db.subOrders.filter((s) => s.status === 'Cancelled').length,
      refundRequests: db.refunds.filter((r) => r.status === 'requested').length,
      dailyGmv,
      weeklyGmv,
      monthlyGmv,
      commissionRevenue,
      projectedCommission,
      deliveryFeeRevenue,
    },
    categoryBreakdown,
    shops: db.shops.map((s) => ({
      ...s,
      effectiveCommissionRate: resolveCommissionRate(db, s),
      productCount: db.shopProducts.filter((sp) => sp.shopId === s.id).length,
    })),
    partners: db.deliveryPartners,
    customers: db.users.filter((u) => u.role === 'customer').map(toSafeUser),
    orders: db.subOrders
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt))
      .map((s) => enrichSubOrder(db, s, false)),
    refunds: db.refunds,
    settlements: db.settlements.map((st) => ({
      ...st,
      shopName: db.shops.find((s) => s.id === st.shopId)?.name ?? 'Shop',
    })),
    coupons: db.coupons,
    tickets: db.supportTickets,
    auditLogs: db.auditLogs.slice(0, 40),
    settings: db.settings,
  });
});

app.patch('/api/admin/shops/:id', requireAuth, requireRole('admin'), async (req: AuthRequest, res) => {
  const parsed = z
    .object({
      verificationStatus: z.enum(['pending', 'verified', 'rejected', 'suspended']).optional(),
      isFeatured: z.boolean().optional(),
      customCommissionRate: z.number().min(0).max(40).nullable().optional(),
    })
    .safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid shop update.' });
    return;
  }
  const shop = await withTransaction((db) => {
    const s = db.shops.find((item) => item.id === req.params.id);
    if (!s) return null;
    if (parsed.data.verificationStatus) {
      s.verificationStatus = parsed.data.verificationStatus as VerificationStatus;
      const seller = db.sellerProfiles.find((p) => p.userId === s.sellerUserId);
      if (seller) seller.verificationStatus = s.verificationStatus;
    }
    if (typeof parsed.data.isFeatured === 'boolean') s.isFeatured = parsed.data.isFeatured;
    if (parsed.data.customCommissionRate !== undefined) {
      s.customCommissionRate = parsed.data.customCommissionRate;
    }
    addAuditLog(
      db,
      req.auth!.userId,
      'UPDATE_SHOP',
      'shop',
      s.id,
      `Updated ${s.name}: status=${s.verificationStatus}, featured=${s.isFeatured}, customCommission=${s.customCommissionRate ?? 'category default'}.`,
    );
    return s;
  });
  if (!shop) {
    res.status(404).json({ error: 'Shop not found.' });
    return;
  }
  res.json({ shop });
});

app.patch('/api/admin/partners/:id', requireAuth, requireRole('admin'), async (req: AuthRequest, res) => {
  const parsed = z
    .object({
      verificationStatus: z.enum(['pending', 'verified', 'rejected', 'suspended']).optional(),
      incentiveBonus: z.number().min(0).optional(),
    })
    .safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid partner update.' });
    return;
  }
  const partner = await withTransaction((db) => {
    const p = db.deliveryPartners.find((item) => item.id === req.params.id);
    if (!p) return null;
    if (parsed.data.verificationStatus) p.verificationStatus = parsed.data.verificationStatus;
    if (typeof parsed.data.incentiveBonus === 'number') p.incentiveBonus = roundMoney(parsed.data.incentiveBonus);
    addAuditLog(db, req.auth!.userId, 'UPDATE_PARTNER', 'delivery_partner', p.id, `Updated ${p.name}: status=${p.verificationStatus}`);
    return p;
  });
  if (!partner) {
    res.status(404).json({ error: 'Partner not found.' });
    return;
  }
  res.json({ partner });
});

app.post('/api/admin/orders/:subOrderId/assign', requireAuth, requireRole('admin'), async (req: AuthRequest, res) => {
  const parsed = z
    .object({ deliveryPartnerId: z.string().optional(), autoAssign: z.boolean().optional() })
    .safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid assignment request.' });
    return;
  }
  try {
    const updated = await withTransaction((db) => {
      const sub = db.subOrders.find((s) => s.id === req.params.subOrderId);
      if (!sub) throw new Error('Order not found.');
      let partner = parsed.data.deliveryPartnerId
        ? db.deliveryPartners.find((p) => p.id === parsed.data.deliveryPartnerId && p.verificationStatus === 'verified')
        : undefined;
      if (!partner && parsed.data.autoAssign) {
        const candidates = db.deliveryPartners.filter((p) => p.verificationStatus === 'verified' && p.isOnline);
        partner = candidates.sort((a, b) => a.completedDeliveries - b.completedDeliveries)[0];
      }
      if (!partner) throw new Error('No verified online delivery partner available.');
      const nowIso = new Date().toISOString();
      sub.deliveryPartnerId = partner.id;
      sub.status = 'Assigned';
      sub.updatedAt = nowIso;
      sub.timeline.push({
        status: 'Assigned',
        note: `Assigned to ${partner.name} (${partner.vehicleType})`,
        actorRole: 'admin',
        timestamp: nowIso,
      });
      db.deliveries.unshift({
        id: genId('del'),
        subOrderId: sub.id,
        deliveryPartnerId: partner.id,
        status: 'assigned',
        assignedAt: nowIso,
        partnerEarning: sub.partnerDeliveryPayout,
      });
      pushNotification(db, partner.userId, `New Delivery: ${sub.subOrderNumber}`, `Pickup ready. Payout ₹${sub.partnerDeliveryPayout}.`, sub.id);
      addAuditLog(db, req.auth!.userId, 'ASSIGN_DELIVERY', 'sub_order', sub.id, `Assigned ${sub.subOrderNumber} to ${partner.name}.`);
      return enrichSubOrder(db, sub, false);
    });
    res.json({ subOrder: updated });
  } catch (error) {
    res.status(400).json({ error: error instanceof Error ? error.message : 'Unable to assign delivery.' });
  }
});

// Category & Subcategory management
app.post('/api/admin/categories', requireAuth, requireRole('admin'), async (req: AuthRequest, res) => {
  const parsed = z
    .object({
      name: z.string().min(2).max(80),
      nameHi: z.string().min(1).max(80),
      commissionRate: z.number().min(0).max(40),
      iconKey: z.string().max(40).optional(),
      sortOrder: z.number().int().min(1).optional(),
    })
    .safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid category details.' });
    return;
  }
  const cat = await withTransaction((db) => {
    const created = {
      id: genId('cat'),
      name: parsed.data.name.trim(),
      nameHi: parsed.data.nameHi.trim(),
      slug: `${slugify(parsed.data.name)}-${Math.random().toString(36).slice(2, 4)}`,
      iconKey: parsed.data.iconKey ?? 'Store',
      commissionRate: roundMoney(parsed.data.commissionRate),
      commissionRangeLabel: `${parsed.data.commissionRate}%`,
      sortOrder: parsed.data.sortOrder ?? db.categories.length + 1,
      isEnabled: true,
    };
    db.categories.push(created);
    addAuditLog(db, req.auth!.userId, 'CREATE_CATEGORY', 'category', created.id, `Added category ${created.name} (${created.commissionRate}% commission).`);
    return created;
  });
  res.status(201).json({ category: cat });
});

app.put('/api/admin/categories/:id', requireAuth, requireRole('admin'), async (req: AuthRequest, res) => {
  const parsed = z
    .object({
      name: z.string().min(2).max(80).optional(),
      nameHi: z.string().min(1).max(80).optional(),
      commissionRate: z.number().min(0).max(40).optional(),
      sortOrder: z.number().int().min(0).optional(),
      isEnabled: z.boolean().optional(),
    })
    .safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid category update.' });
    return;
  }
  const cat = await withTransaction((db) => {
    const c = db.categories.find((item) => item.id === req.params.id);
    if (!c) return null;
    Object.assign(c, parsed.data);
    addAuditLog(db, req.auth!.userId, 'UPDATE_CATEGORY', 'category', c.id, `Updated ${c.name}: commission=${c.commissionRate}%, enabled=${c.isEnabled}, order=${c.sortOrder}.`);
    return c;
  });
  if (!cat) {
    res.status(404).json({ error: 'Category not found.' });
    return;
  }
  res.json({ category: cat });
});

// Assisted Onboarding: Admin creates catalog product on behalf of a shopkeeper
app.post('/api/admin/assisted-product', requireAuth, requireRole('admin'), async (req: AuthRequest, res) => {
  const parsed = z
    .object({
      shopId: z.string().min(1),
      name: z.string().min(2).max(120),
      nameHi: z.string().max(120).optional(),
      brand: z.string().max(60).optional(),
      categoryId: z.string().min(1),
      unit: z.string().min(1).max(40),
      mrp: z.number().positive(),
      sellingPrice: z.number().positive(),
      stock: z.number().int().min(0),
      description: z.string().max(400).optional(),
    })
    .safeParse(req.body);
  if (!parsed.success || parsed.data.sellingPrice > parsed.data.mrp) {
    res.status(400).json({ error: 'Check product fields (selling price cannot exceed MRP).' });
    return;
  }
  const result = await withTransaction((db) => {
    const shop = db.shops.find((s) => s.id === parsed.data.shopId);
    if (!shop) return null;
    const sub = db.subcategories.find((s) => s.categoryId === parsed.data.categoryId) ?? db.subcategories[0];
    const master = {
      id: genId('mp'),
      sku: `AST-${Math.floor(10000 + Math.random() * 90000)}`,
      name: parsed.data.name.trim(),
      nameHi: parsed.data.nameHi?.trim() || parsed.data.name.trim(),
      brand: parsed.data.brand?.trim() || shop.name,
      categoryId: parsed.data.categoryId,
      subcategoryId: sub.id,
      description: parsed.data.description?.trim() || 'Added via platform assisted onboarding.',
      descriptionHi: parsed.data.description?.trim() || 'प्लेटफ़ॉर्म सहायता टीम द्वारा जोड़ा गया उत्पाद।',
      unit: parsed.data.unit.trim(),
      isApproved: true,
      createdBy: 'admin' as const,
      createdAt: new Date().toISOString(),
    };
    db.products.unshift(master);
    const sp = {
      id: genId('sp'),
      shopId: shop.id,
      masterProductId: master.id,
      mrp: roundMoney(parsed.data.mrp),
      sellingPrice: roundMoney(parsed.data.sellingPrice),
      stock: parsed.data.stock,
      lowStockThreshold: 5,
      isAvailable: true,
      isBestSeller: false,
      isTodayOffer: parsed.data.sellingPrice < parsed.data.mrp,
      isNewlyAdded: true,
      isSponsored: false,
      onboardingMethod: 'assisted' as const,
      discountLabel: parsed.data.sellingPrice < parsed.data.mrp ? `${Math.round((1 - parsed.data.sellingPrice / parsed.data.mrp) * 100)}% off` : undefined,
      rating: 5.0,
      reviewCount: 0,
      updatedAt: new Date().toISOString(),
    };
    db.shopProducts.unshift(sp);
    addAuditLog(db, req.auth!.userId, 'ASSISTED_PRODUCT_ADD', 'shop_product', sp.id, `Added ${master.name} for ${shop.name} via assisted onboarding.`);
    return enrichShopProduct(db, sp);
  });
  if (!result) {
    res.status(404).json({ error: 'Target shop not found.' });
    return;
  }
  res.status(201).json({ product: result });
});

app.patch('/api/admin/refunds/:id', requireAuth, requireRole('admin'), async (req: AuthRequest, res) => {
  const parsed = z
    .object({
      status: z.enum(['approved', 'refunded', 'rejected']),
      adminNote: z.string().max(300).optional(),
    })
    .safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid refund decision.' });
    return;
  }
  const refund = await withTransaction((db) => {
    const r = db.refunds.find((item) => item.id === req.params.id);
    if (!r) return null;
    const nowIso = new Date().toISOString();
    r.status = parsed.data.status;
    r.adminNote = parsed.data.adminNote?.trim();
    r.updatedAt = nowIso;
    const sub = db.subOrders.find((s) => s.id === r.subOrderId);
    if (sub) {
      if (parsed.data.status === 'refunded') {
        sub.status = 'Refunded';
        sub.updatedAt = nowIso;
        sub.timeline.push({ status: 'Refunded', note: r.adminNote || 'Refund processed & commission reversed', actorRole: 'admin', timestamp: nowIso });
        // Reverse commission and settlement!
        const com = db.commissions.find((c) => c.subOrderId === sub.id);
        if (com) {
          com.status = 'reversed';
          com.updatedAt = nowIso;
        }
        const setRec = db.settlements.find((st) => st.subOrderId === sub.id);
        if (setRec) setRec.status = 'reversed';
        const pay = db.payments.find((p) => p.parentOrderId === sub.parentOrderId);
        if (pay) {
          pay.status = 'refunded';
          pay.updatedAt = nowIso;
        }
      } else if (parsed.data.status === 'rejected') {
        sub.status = 'Delivered';
        sub.updatedAt = nowIso;
        sub.timeline.push({ status: 'Delivered', note: r.adminNote || 'Refund request declined', actorRole: 'admin', timestamp: nowIso });
      }
      pushNotification(db, r.customerUserId, `Refund ${parsed.data.status.toUpperCase()}: ${sub.subOrderNumber}`, r.adminNote || `Your refund request of ₹${r.amount} is ${parsed.data.status}.`, r.id);
    }
    addAuditLog(db, req.auth!.userId, 'PROCESS_REFUND', 'refund', r.id, `Refund ${r.id} marked ${r.status} (₹${r.amount}).`);
    return r;
  });
  if (!refund) {
    res.status(404).json({ error: 'Refund record not found.' });
    return;
  }
  res.json({ refund });
});

app.post('/api/admin/settlements/:id/mark-paid', requireAuth, requireRole('admin'), async (req: AuthRequest, res) => {
  const parsed = z.object({ payoutReference: z.string().min(3).max(60) }).safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Enter a bank/UPI payout reference ID.' });
    return;
  }
  const settlement = await withTransaction((db) => {
    const s = db.settlements.find((item) => item.id === req.params.id);
    if (!s) return null;
    s.status = 'paid';
    s.payoutReference = parsed.data.payoutReference.trim();
    s.paidAt = new Date().toISOString();
    addAuditLog(db, req.auth!.userId, 'SETTLEMENT_PAID', 'settlement', s.id, `Paid ₹${s.netPayout} ref ${s.payoutReference}.`);
    return s;
  });
  if (!settlement) {
    res.status(404).json({ error: 'Settlement not found.' });
    return;
  }
  res.json({ settlement });
});

app.post('/api/admin/coupons', requireAuth, requireRole('admin'), async (req: AuthRequest, res) => {
  const parsed = z
    .object({
      code: z.string().min(3).max(20),
      title: z.string().min(3).max(120),
      titleHi: z.string().max(120).optional(),
      discountType: z.enum(['flat', 'percent']),
      discountValue: z.number().positive(),
      minOrderValue: z.number().min(0),
      maxDiscount: z.number().positive(),
    })
    .safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid coupon configuration.' });
    return;
  }
  const coupon = await withTransaction((db) => {
    const created = {
      id: genId('cpn'),
      code: parsed.data.code.trim().toUpperCase(),
      title: parsed.data.title.trim(),
      titleHi: parsed.data.titleHi?.trim() || parsed.data.title.trim(),
      discountType: parsed.data.discountType,
      discountValue: parsed.data.discountValue,
      minOrderValue: parsed.data.minOrderValue,
      maxDiscount: parsed.data.maxDiscount,
      isActive: true,
      expiresAt: new Date(Date.now() + 60 * 24 * 3600 * 1000).toISOString(),
      usageCount: 0,
    };
    db.coupons.unshift(created);
    addAuditLog(db, req.auth!.userId, 'CREATE_COUPON', 'coupon', created.id, `Created coupon ${created.code}.`);
    return created;
  });
  res.status(201).json({ coupon });
});

app.put('/api/admin/settings', requireAuth, requireRole('admin'), async (req: AuthRequest, res) => {
  const parsed = z
    .object({
      platformName: z.string().min(2).max(80).optional(),
      operatingTown: z.string().min(2).max(80).optional(),
      defaultDeliveryRadiusKm: z.number().min(1).max(60).optional(),
      defaultDeliveryFee: z.number().min(0).max(500).optional(),
      freeDeliveryThreshold: z.number().min(0).max(10000).optional(),
      minimumOrderValue: z.number().min(0).max(5000).optional(),
      partnerBasePayoutPerDrop: z.number().min(5).max(500).optional(),
      codEnabled: z.boolean().optional(),
      upiEnabled: z.boolean().optional(),
      onlinePaymentEnabled: z.boolean().optional(),
      promoBannerEn: z.string().max(240).optional(),
      promoBannerHi: z.string().max(240).optional(),
      promoBannerEnabled: z.boolean().optional(),
      supportPhone: z.string().max(30).optional(),
      supportEmail: z.string().max(100).optional(),
    })
    .safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid settings update.' });
    return;
  }
  const settings = await withTransaction((db) => {
    Object.assign(db.settings, parsed.data);
    addAuditLog(db, req.auth!.userId, 'UPDATE_SETTINGS', 'settings', 'global', 'Updated platform configuration.');
    return db.settings;
  });
  res.json({ settings });
});

app.patch('/api/admin/tickets/:id', requireAuth, requireRole('admin'), async (req: AuthRequest, res) => {
  const parsed = z
    .object({
      status: z.enum(['open', 'in_progress', 'resolved']),
      adminReply: z.string().max(400).optional(),
    })
    .safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid ticket update.' });
    return;
  }
  const ticket = await withTransaction((db) => {
    const t = db.supportTickets.find((item) => item.id === req.params.id);
    if (!t) return null;
    t.status = parsed.data.status;
    if (parsed.data.adminReply) t.adminReply = parsed.data.adminReply.trim();
    t.updatedAt = new Date().toISOString();
    return t;
  });
  if (!ticket) {
    res.status(404).json({ error: 'Ticket not found.' });
    return;
  }
  res.json({ ticket });
});

// ---------------------------------------------------------------------------
// Frontend Serving (Vite dev middleware or built dist/)
// ---------------------------------------------------------------------------
async function startServer() {
  if (!isProduction) {
    const { createServer: createViteServer } = await import('vite');
    const disableHmr = process.env['DISABLE_HMR'] === 'true' || Boolean(process.env['APP_URL']);
    const vite = await createViteServer({
      server: {
        middlewareMode: true,
        hmr: disableHmr ? false : undefined,
        ws: disableHmr ? false : undefined,
        watch: disableHmr ? null : undefined,
      },
      appType: 'spa',
    });
    if (disableHmr) {
      app.get('/@vite/client', async (_req: Request, res: Response, next) => {
        try {
          const transformed = await vite.transformRequest('/@vite/client');
          if (!transformed) {
            next();
            return;
          }
          const patched = transformed.code.replace(
            'transport.connect(createHMRHandler(handleMessage));',
            '/* HMR WebSocket disabled in hosted preview */'
          );
          res.type('application/javascript').send(patched);
        } catch (err) {
          next(err);
        }
      });
    }
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req: Request, res: Response) => {
      const indexHtml = path.join(distDir, 'index.html');
      if (fs.existsSync(indexHtml)) {
        res.sendFile(indexHtml);
      } else {
        res.status(404).send('Build output not found. Run npm run build first.');
      }
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`ApnaBazaar running on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
