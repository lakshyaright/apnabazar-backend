import { genId, roundMoney } from './db.ts';
import type {
  Coupon,
  MarketplaceDatabase,
  MasterProduct,
  Shop,
  ShopProduct,
  SubOrder,
} from './types.ts';

export function resolveCommissionRate(
  db: MarketplaceDatabase,
  shop: Shop,
  masterProduct?: MasterProduct,
): number {
  if (typeof shop.customCommissionRate === 'number' && !Number.isNaN(shop.customCommissionRate)) {
    return shop.customCommissionRate;
  }
  const catId = masterProduct?.categoryId ?? shop.categoryId;
  const cat = db.categories.find((c) => c.id === catId);
  return cat ? cat.commissionRate : 5.0;
}

export function resolveDeliveryFee(
  db: MarketplaceDatabase,
  pincode: string,
  itemsSubtotal: number,
  shopCount: number,
): { fee: number; areaName: string; isServiceable: boolean } {
  const area = db.settings.serviceableAreas.find((a) => a.isActive && a.pincode === pincode);
  if (!area) {
    return { fee: 0, areaName: '', isServiceable: false };
  }
  if (itemsSubtotal >= db.settings.freeDeliveryThreshold) {
    return { fee: 0, areaName: area.town, isServiceable: true };
  }
  // Base fee for first shop + ₹10 extra drop fee for each additional shop in multi-shop order
  const multiShopExtra = Math.max(0, shopCount - 1) * 10;
  return {
    fee: roundMoney(area.deliveryFee + multiShopExtra),
    areaName: area.town,
    isServiceable: true,
  };
}

export function evaluateCoupon(
  db: MarketplaceDatabase,
  code: string | undefined,
  subtotal: number,
): { coupon?: Coupon; discount: number; error?: string } {
  if (!code || !code.trim()) return { discount: 0 };
  const normalized = code.trim().toUpperCase();
  const coupon = db.coupons.find((c) => c.code.toUpperCase() === normalized);
  if (!coupon || !coupon.isActive) {
    return { discount: 0, error: 'Coupon code is invalid or inactive.' };
  }
  if (new Date(coupon.expiresAt).getTime() < Date.now()) {
    return { discount: 0, error: 'This coupon has expired.' };
  }
  if (subtotal < coupon.minOrderValue) {
    return { discount: 0, error: `Minimum order value ₹${coupon.minOrderValue} required for ${coupon.code}.` };
  }
  const raw =
    coupon.discountType === 'flat'
      ? coupon.discountValue
      : (subtotal * coupon.discountValue) / 100;
  const capped = Math.min(raw, coupon.maxDiscount || raw, subtotal);
  return { coupon, discount: roundMoney(capped) };
}

export function enrichShopProduct(db: MarketplaceDatabase, sp: ShopProduct) {
  const master = db.products.find((p) => p.id === sp.masterProductId);
  const shop = db.shops.find((s) => s.id === sp.shopId);
  const category = master ? db.categories.find((c) => c.id === master.categoryId) : undefined;
  const subcategory = master ? db.subcategories.find((s) => s.id === master.subcategoryId) : undefined;
  if (!master || !shop) return null;
  const commissionRate = resolveCommissionRate(db, shop, master);
  const otherShopsCount = db.shopProducts.filter(
    (other) => other.masterProductId === master.id && other.shopId !== shop.id && other.isAvailable && other.stock > 0,
  ).length;
  return {
    ...sp,
    masterProduct: master,
    shop: {
      id: shop.id,
      name: shop.name,
      nameHi: shop.nameHi,
      area: shop.area,
      villageOrTown: shop.villageOrTown,
      pincode: shop.pincode,
      serviceablePincodes: shop.serviceablePincodes,
      prepTimeMinutes: shop.prepTimeMinutes,
      isOpen: shop.isOpen,
      isFeatured: shop.isFeatured,
      verificationStatus: shop.verificationStatus,
      rating: shop.rating,
      reviewCount: shop.reviewCount,
      phone: shop.phone,
    },
    category: category ? { id: category.id, name: category.name, nameHi: category.nameHi, slug: category.slug, iconKey: category.iconKey, commissionRate: category.commissionRate } : null,
    subcategory: subcategory ? { id: subcategory.id, name: subcategory.name, nameHi: subcategory.nameHi } : null,
    commissionRate,
    otherShopsCount,
  };
}

export function enrichSubOrder(db: MarketplaceDatabase, sub: SubOrder, includeOtp: boolean) {
  const parent = db.orders.find((o) => o.id === sub.parentOrderId);
  const shop = db.shops.find((s) => s.id === sub.shopId);
  const partner = sub.deliveryPartnerId
    ? db.deliveryPartners.find((p) => p.id === sub.deliveryPartnerId)
    : undefined;
  const items = db.orderItems.filter((i) => i.subOrderId === sub.id);
  const refund = db.refunds.find((r) => r.subOrderId === sub.id);
  const settlement = db.settlements.find((s) => s.subOrderId === sub.id);
  const commission = db.commissions.find((c) => c.subOrderId === sub.id);

  return {
    ...sub,
    deliveryOtp: includeOtp ? sub.deliveryOtp : undefined,
    orderNumber: parent?.orderNumber ?? '',
    deliverySlot: parent?.deliverySlot ?? '',
    paymentMethod: parent?.paymentMethod ?? 'COD',
    paymentStatus: parent?.paymentStatus ?? 'pending',
    addressSnapshot: parent?.addressSnapshot,
    shop: shop
      ? {
          id: shop.id,
          name: shop.name,
          nameHi: shop.nameHi,
          phone: shop.phone,
          address: shop.address,
          area: shop.area,
          villageOrTown: shop.villageOrTown,
          pincode: shop.pincode,
        }
      : null,
    deliveryPartner: partner
      ? {
          id: partner.id,
          name: partner.name,
          phone: partner.phone,
          vehicleType: partner.vehicleType,
          vehicleNumber: partner.vehicleNumber,
        }
      : null,
    items,
    refund: refund ?? null,
    settlement: settlement ?? null,
    commissionRecord: commission ?? null,
  };
}

export function addAuditLog(
  db: MarketplaceDatabase,
  actorUserId: string,
  action: string,
  entityType: string,
  entityId: string,
  details: string,
): void {
  const actor = db.users.find((u) => u.id === actorUserId);
  db.auditLogs.unshift({
    id: genId('aud'),
    actorUserId,
    actorName: actor?.name ?? 'System',
    action,
    entityType,
    entityId,
    details,
    createdAt: new Date().toISOString(),
  });
}

export function pushNotification(
  db: MarketplaceDatabase,
  userId: string,
  title: string,
  message: string,
  relatedId?: string,
): void {
  db.notifications.unshift({
    id: genId('not'),
    userId,
    title,
    message,
    isRead: false,
    relatedId,
    createdAt: new Date().toISOString(),
  });
}

export function slugify(text: string): string {
  return text
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/(^-|-$)/g, '')
    .slice(0, 60) || 'item';
}

export function parseSimpleCsv(csvText: string): Array<Record<string, string>> {
  const lines = csvText
    .replace(/\r\n/g, '\n')
    .replace(/\r/g, '\n')
    .split('\n')
    .map((l) => l.trim())
    .filter(Boolean);
  if (lines.length < 2) return [];

  const splitRow = (line: string): string[] => {
    const cells: string[] = [];
    let current = '';
    let inQuotes = false;
    for (let i = 0; i < line.length; i++) {
      const ch = line[i];
      if (ch === '"') {
        if (inQuotes && line[i + 1] === '"') {
          current += '"';
          i++;
        } else {
          inQuotes = !inQuotes;
        }
      } else if (ch === ',' && !inQuotes) {
        cells.push(current.trim());
        current = '';
      } else {
        current += ch;
      }
    }
    cells.push(current.trim());
    return cells;
  };

  const headers = splitRow(lines[0]).map((h) => h.toLowerCase().replace(/\s+/g, '_'));
  return lines.slice(1).map((line) => {
    const values = splitRow(line);
    const obj: Record<string, string> = {};
    headers.forEach((h, idx) => {
      obj[h] = values[idx] ?? '';
    });
    return obj;
  });
}
