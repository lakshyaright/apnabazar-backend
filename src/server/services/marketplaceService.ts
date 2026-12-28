import { getDb } from '../db.ts';
import { enrichShopProduct, resolveCommissionRate } from '../helpers.ts';

export interface ProductQuery {
  search?: string;
  categoryId?: string;
  subcategoryId?: string;
  shopId?: string;
  pincode?: string;
  minPrice?: number;
  maxPrice?: number;
  inStockOnly?: boolean;
  section?: string;
  sort?: string;
}

export interface ShopQuery {
  pincode?: string;
  categoryId?: string;
  includeAll?: boolean;
}

/**
 * Business Logic Tier (Tier 2):
 * Encapsulates catalog discovery, category-to-shop resolution, pricing/commission rules,
 * and cross-shop matching independently from HTTP controllers and storage details.
 */
export const marketplaceService = {
  getPublicConfig() {
    const db = getDb();
    return {
      settings: db.settings,
      coupons: db.coupons.filter((c) => c.isActive && new Date(c.expiresAt).getTime() > Date.now()),
      demoAccounts: db.users
        .filter((u) => u.isDemo && ['u-cust-1', 'u-sell-1', 'u-del-1', 'u-admin-1'].includes(u.id))
        .map((u) => ({
          id: u.id,
          name: u.name,
          role: u.role,
          phone: u.phone,
          email: u.email,
        })),
    };
  },

  listCategories() {
    const db = getDb();
    return [...db.categories]
      .sort((a, b) => a.sortOrder - b.sortOrder)
      .map((cat) => ({
        ...cat,
        subcategories: db.subcategories
          .filter((s) => s.categoryId === cat.id)
          .sort((a, b) => a.sortOrder - b.sortOrder),
        productCount: db.shopProducts.filter((sp) => {
          const master = db.products.find((p) => p.id === sp.masterProductId);
          return master?.categoryId === cat.id && sp.isAvailable;
        }).length,
      }));
  },

  listShops(query: ShopQuery) {
    const db = getDb();
    let shops = db.shops.filter((s) => query.includeAll || s.verificationStatus === 'verified');
    if (query.pincode) {
      shops = shops.filter((s) => s.serviceablePincodes.includes(query.pincode!));
    }
    if (query.categoryId) {
      const targetCat = query.categoryId;
      shops = shops.filter((s) => {
        if (s.categoryId === targetCat) return true;
        // Also include shops stocking at least one approved available product in this category
        return db.shopProducts.some((sp) => {
          if (sp.shopId !== s.id || !sp.isAvailable) return false;
          const master = db.products.find((p) => p.id === sp.masterProductId);
          return master?.categoryId === targetCat && master.isApproved;
        });
      });
    }
    return shops.map((s) => {
      const cat = db.categories.find((c) => c.id === s.categoryId);
      const productCount = db.shopProducts.filter((sp) => {
        if (sp.shopId !== s.id || !sp.isAvailable) return false;
        if (!query.categoryId) return true;
        const master = db.products.find((p) => p.id === sp.masterProductId);
        return master?.categoryId === query.categoryId;
      }).length;
      const totalProductCount = db.shopProducts.filter((sp) => sp.shopId === s.id && sp.isAvailable).length;
      return {
        ...s,
        categoryName: cat?.name ?? '',
        categoryNameHi: cat?.nameHi ?? '',
        productCount: query.categoryId ? productCount : totalProductCount,
        effectiveCommissionRate: resolveCommissionRate(db, s),
      };
    });
  },

  listProducts(query: ProductQuery) {
    const db = getDb();
    const search = query.search?.trim().toLowerCase() ?? '';
    let items = db.shopProducts
      .map((sp) => enrichShopProduct(db, sp))
      .filter((item): item is NonNullable<typeof item> => Boolean(item))
      .filter((item) => item.shop.verificationStatus === 'verified' && item.masterProduct.isApproved);

    if (query.pincode) {
      items = items.filter((item) => item.shop.serviceablePincodes.includes(query.pincode!));
    }
    if (query.categoryId) {
      items = items.filter((item) => item.masterProduct.categoryId === query.categoryId);
    }
    if (query.subcategoryId) {
      items = items.filter((item) => item.masterProduct.subcategoryId === query.subcategoryId);
    }
    if (query.shopId) {
      items = items.filter((item) => item.shopId === query.shopId);
    }
    if (query.inStockOnly) {
      items = items.filter((item) => item.isAvailable && item.stock > 0);
    }
    if (typeof query.minPrice === 'number' && Number.isFinite(query.minPrice) && query.minPrice > 0) {
      items = items.filter((item) => item.sellingPrice >= query.minPrice!);
    }
    if (typeof query.maxPrice === 'number' && Number.isFinite(query.maxPrice) && query.maxPrice < Infinity) {
      items = items.filter((item) => item.sellingPrice <= query.maxPrice!);
    }
    if (query.section === 'bestsellers') items = items.filter((item) => item.isBestSeller);
    if (query.section === 'offers') items = items.filter((item) => item.isTodayOffer);
    if (query.section === 'new') items = items.filter((item) => item.isNewlyAdded);

    if (search) {
      items = items.filter((item) => {
        const m = item.masterProduct;
        return (
          m.name.toLowerCase().includes(search) ||
          m.nameHi.toLowerCase().includes(search) ||
          m.brand.toLowerCase().includes(search) ||
          m.description.toLowerCase().includes(search) ||
          item.shop.name.toLowerCase().includes(search) ||
          item.shop.nameHi.toLowerCase().includes(search) ||
          (item.category?.name.toLowerCase().includes(search) ?? false)
        );
      });
    }

    const sort = query.sort ?? 'featured';
    if (sort === 'price_asc') items.sort((a, b) => a.sellingPrice - b.sellingPrice);
    else if (sort === 'price_desc') items.sort((a, b) => b.sellingPrice - a.sellingPrice);
    else if (sort === 'rating') items.sort((a, b) => b.rating - a.rating);
    else if (sort === 'newest') items.sort((a, b) => b.updatedAt.localeCompare(a.updatedAt));
    else items.sort((a, b) => Number(b.isSponsored) - Number(a.isSponsored) || Number(b.isBestSeller) - Number(a.isBestSeller) || b.rating - a.rating);

    return items;
  },
};
