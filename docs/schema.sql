-- Local Market Online — PostgreSQL Relational Schema Migration
-- Master product catalog is strictly separated from shop-specific listings (shop_products).

CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  phone VARCHAR(15) NOT NULL UNIQUE,
  email TEXT UNIQUE,
  role TEXT NOT NULL CHECK (role IN ('customer', 'seller', 'delivery', 'admin')),
  password_hash TEXT NOT NULL,
  password_salt TEXT NOT NULL,
  preferred_language VARCHAR(5) NOT NULL DEFAULT 'en',
  is_active BOOLEAN NOT NULL DEFAULT TRUE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS customer_profiles (
  user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  default_address_id TEXT,
  wishlist_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
  recently_viewed_ids JSONB NOT NULL DEFAULT '[]'::jsonb
);

CREATE TABLE IF NOT EXISTS seller_profiles (
  user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  owner_name TEXT NOT NULL,
  onboarding_method TEXT NOT NULL CHECK (onboarding_method IN ('self-service', 'assisted')),
  verification_status TEXT NOT NULL DEFAULT 'pending' CHECK (verification_status IN ('pending', 'verified', 'rejected', 'suspended')),
  gst_number TEXT,
  upi_id TEXT,
  bank_account_last4 VARCHAR(4),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS addresses (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  label TEXT NOT NULL,
  recipient_name TEXT NOT NULL,
  phone VARCHAR(15) NOT NULL,
  line1 TEXT NOT NULL,
  landmark TEXT,
  village_or_town TEXT NOT NULL,
  area TEXT NOT NULL,
  pincode VARCHAR(10) NOT NULL,
  is_default BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_addresses_user_pincode ON addresses(user_id, pincode);

CREATE TABLE IF NOT EXISTS categories (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  name_hi TEXT NOT NULL,
  slug TEXT NOT NULL UNIQUE,
  icon_key TEXT NOT NULL,
  commission_rate NUMERIC(5,2) NOT NULL DEFAULT 5.00 CHECK (commission_rate >= 0 AND commission_rate <= 40),
  sort_order INT NOT NULL DEFAULT 0,
  is_enabled BOOLEAN NOT NULL DEFAULT TRUE,
  image_url TEXT
);

CREATE TABLE IF NOT EXISTS subcategories (
  id TEXT PRIMARY KEY,
  category_id TEXT NOT NULL REFERENCES categories(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  name_hi TEXT NOT NULL,
  slug TEXT NOT NULL,
  sort_order INT NOT NULL DEFAULT 0,
  is_enabled BOOLEAN NOT NULL DEFAULT TRUE,
  UNIQUE (category_id, slug)
);

CREATE TABLE IF NOT EXISTS shops (
  id TEXT PRIMARY KEY,
  seller_user_id TEXT NOT NULL REFERENCES users(id),
  category_id TEXT NOT NULL REFERENCES categories(id),
  name TEXT NOT NULL,
  name_hi TEXT NOT NULL,
  slug TEXT NOT NULL UNIQUE,
  description TEXT NOT NULL,
  description_hi TEXT NOT NULL,
  phone VARCHAR(15) NOT NULL,
  address TEXT NOT NULL,
  village_or_town TEXT NOT NULL,
  area TEXT NOT NULL,
  pincode VARCHAR(10) NOT NULL,
  serviceable_pincodes TEXT[] NOT NULL DEFAULT '{}',
  delivery_radius_km NUMERIC(5,2) NOT NULL DEFAULT 10,
  opening_time VARCHAR(5) NOT NULL,
  closing_time VARCHAR(5) NOT NULL,
  prep_time_minutes INT NOT NULL DEFAULT 25,
  is_open BOOLEAN NOT NULL DEFAULT TRUE,
  is_featured BOOLEAN NOT NULL DEFAULT FALSE,
  verification_status TEXT NOT NULL DEFAULT 'pending' CHECK (verification_status IN ('pending', 'verified', 'rejected', 'suspended')),
  custom_commission_rate NUMERIC(5,2),
  rating NUMERIC(3,2) NOT NULL DEFAULT 5.00,
  review_count INT NOT NULL DEFAULT 0,
  image_url TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_shops_category_verified ON shops(category_id, verification_status);

CREATE TABLE IF NOT EXISTS delivery_partners (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL UNIQUE REFERENCES users(id),
  name TEXT NOT NULL,
  phone VARCHAR(15) NOT NULL,
  vehicle_type TEXT NOT NULL CHECK (vehicle_type IN ('bicycle', 'scooter', 'motorcycle', 'e-rickshaw')),
  vehicle_number TEXT NOT NULL,
  area TEXT NOT NULL,
  pincode VARCHAR(10) NOT NULL,
  is_online BOOLEAN NOT NULL DEFAULT FALSE,
  verification_status TEXT NOT NULL DEFAULT 'pending' CHECK (verification_status IN ('pending', 'verified', 'rejected', 'suspended')),
  completed_deliveries INT NOT NULL DEFAULT 0,
  total_earnings NUMERIC(12,2) NOT NULL DEFAULT 0,
  incentive_bonus NUMERIC(12,2) NOT NULL DEFAULT 0,
  rating NUMERIC(3,2) NOT NULL DEFAULT 5.00,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Master product catalog (shared across shops)
CREATE TABLE IF NOT EXISTS products (
  id TEXT PRIMARY KEY,
  sku TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL,
  name_hi TEXT NOT NULL,
  brand TEXT NOT NULL,
  category_id TEXT NOT NULL REFERENCES categories(id),
  subcategory_id TEXT NOT NULL REFERENCES subcategories(id),
  description TEXT NOT NULL,
  description_hi TEXT NOT NULL,
  unit TEXT NOT NULL,
  image_url TEXT,
  is_approved BOOLEAN NOT NULL DEFAULT TRUE,
  created_by TEXT NOT NULL CHECK (created_by IN ('admin', 'seller')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Shop-specific product listings & inventory
CREATE TABLE IF NOT EXISTS shop_products (
  id TEXT PRIMARY KEY,
  shop_id TEXT NOT NULL REFERENCES shops(id) ON DELETE CASCADE,
  master_product_id TEXT NOT NULL REFERENCES products(id),
  mrp NUMERIC(10,2) NOT NULL CHECK (mrp >= 0),
  selling_price NUMERIC(10,2) NOT NULL CHECK (selling_price >= 0 AND selling_price <= mrp),
  stock INT NOT NULL DEFAULT 0 CHECK (stock >= 0),
  low_stock_threshold INT NOT NULL DEFAULT 5,
  is_available BOOLEAN NOT NULL DEFAULT TRUE,
  is_best_seller BOOLEAN NOT NULL DEFAULT FALSE,
  is_today_offer BOOLEAN NOT NULL DEFAULT FALSE,
  is_newly_added BOOLEAN NOT NULL DEFAULT TRUE,
  is_sponsored BOOLEAN NOT NULL DEFAULT FALSE,
  onboarding_method TEXT NOT NULL CHECK (onboarding_method IN ('self-service', 'assisted')),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (shop_id, master_product_id)
);
CREATE INDEX IF NOT EXISTS idx_shop_products_shop ON shop_products(shop_id, is_available);

CREATE TABLE IF NOT EXISTS orders (
  id TEXT PRIMARY KEY,
  order_number TEXT NOT NULL UNIQUE,
  customer_user_id TEXT NOT NULL REFERENCES users(id),
  address_snapshot JSONB NOT NULL,
  delivery_slot TEXT NOT NULL,
  payment_method TEXT NOT NULL CHECK (payment_method IN ('COD', 'UPI', 'ONLINE')),
  payment_status TEXT NOT NULL,
  coupon_code TEXT,
  coupon_discount NUMERIC(10,2) NOT NULL DEFAULT 0,
  items_subtotal NUMERIC(10,2) NOT NULL,
  delivery_fee_total NUMERIC(10,2) NOT NULL DEFAULT 0,
  grand_total NUMERIC(10,2) NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS sub_orders (
  id TEXT PRIMARY KEY,
  sub_order_number TEXT NOT NULL UNIQUE,
  parent_order_id TEXT NOT NULL REFERENCES orders(id) ON DELETE CASCADE,
  customer_user_id TEXT NOT NULL REFERENCES users(id),
  shop_id TEXT NOT NULL REFERENCES shops(id),
  delivery_partner_id TEXT REFERENCES delivery_partners(id),
  status TEXT NOT NULL,
  delivery_otp VARCHAR(6) NOT NULL,
  items_subtotal NUMERIC(10,2) NOT NULL,
  coupon_discount_share NUMERIC(10,2) NOT NULL DEFAULT 0,
  delivery_fee NUMERIC(10,2) NOT NULL DEFAULT 0,
  total_amount NUMERIC(10,2) NOT NULL,
  commission_rate NUMERIC(5,2) NOT NULL,
  commission_amount NUMERIC(10,2) NOT NULL,
  expected_seller_payout NUMERIC(10,2) NOT NULL,
  partner_delivery_payout NUMERIC(10,2) NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_sub_orders_shop_status ON sub_orders(shop_id, status);

CREATE TABLE IF NOT EXISTS order_items (
  id TEXT PRIMARY KEY,
  parent_order_id TEXT NOT NULL REFERENCES orders(id) ON DELETE CASCADE,
  sub_order_id TEXT NOT NULL REFERENCES sub_orders(id) ON DELETE CASCADE,
  shop_product_id TEXT NOT NULL REFERENCES shop_products(id),
  master_product_id TEXT NOT NULL REFERENCES products(id),
  product_name TEXT NOT NULL,
  unit TEXT NOT NULL,
  quantity INT NOT NULL CHECK (quantity > 0),
  unit_price NUMERIC(10,2) NOT NULL,
  mrp NUMERIC(10,2) NOT NULL,
  line_total NUMERIC(10,2) NOT NULL
);

CREATE TABLE IF NOT EXISTS deliveries (
  id TEXT PRIMARY KEY,
  sub_order_id TEXT NOT NULL REFERENCES sub_orders(id) ON DELETE CASCADE,
  delivery_partner_id TEXT NOT NULL REFERENCES delivery_partners(id),
  status TEXT NOT NULL,
  assigned_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  accepted_at TIMESTAMPTZ,
  picked_up_at TIMESTAMPTZ,
  delivered_at TIMESTAMPTZ,
  partner_earning NUMERIC(10,2) NOT NULL
);

CREATE TABLE IF NOT EXISTS payments (
  id TEXT PRIMARY KEY,
  parent_order_id TEXT NOT NULL REFERENCES orders(id),
  customer_user_id TEXT NOT NULL REFERENCES users(id),
  method TEXT NOT NULL,
  amount NUMERIC(10,2) NOT NULL,
  status TEXT NOT NULL,
  reference_id TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS commissions (
  id TEXT PRIMARY KEY,
  sub_order_id TEXT NOT NULL UNIQUE REFERENCES sub_orders(id),
  shop_id TEXT NOT NULL REFERENCES shops(id),
  category_id TEXT NOT NULL REFERENCES categories(id),
  order_subtotal NUMERIC(10,2) NOT NULL,
  rate_percent NUMERIC(5,2) NOT NULL,
  amount NUMERIC(10,2) NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('projected', 'earned', 'reversed')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS settlements (
  id TEXT PRIMARY KEY,
  sub_order_id TEXT NOT NULL UNIQUE REFERENCES sub_orders(id),
  shop_id TEXT NOT NULL REFERENCES shops(id),
  gross_amount NUMERIC(10,2) NOT NULL,
  commission_amount NUMERIC(10,2) NOT NULL,
  net_payout NUMERIC(10,2) NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('pending', 'eligible', 'paid', 'reversed')),
  payout_reference TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  paid_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS coupons (
  id TEXT PRIMARY KEY,
  code TEXT NOT NULL UNIQUE,
  title TEXT NOT NULL,
  title_hi TEXT NOT NULL,
  discount_type TEXT NOT NULL CHECK (discount_type IN ('flat', 'percent')),
  discount_value NUMERIC(10,2) NOT NULL,
  min_order_value NUMERIC(10,2) NOT NULL DEFAULT 0,
  max_discount NUMERIC(10,2) NOT NULL DEFAULT 0,
  is_active BOOLEAN NOT NULL DEFAULT TRUE,
  expires_at TIMESTAMPTZ NOT NULL,
  usage_count INT NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS reviews (
  id TEXT PRIMARY KEY,
  shop_id TEXT NOT NULL REFERENCES shops(id),
  master_product_id TEXT REFERENCES products(id),
  sub_order_id TEXT REFERENCES sub_orders(id),
  customer_user_id TEXT NOT NULL REFERENCES users(id),
  customer_name TEXT NOT NULL,
  rating INT NOT NULL CHECK (rating BETWEEN 1 AND 5),
  comment TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS notifications (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  title TEXT NOT NULL,
  message TEXT NOT NULL,
  is_read BOOLEAN NOT NULL DEFAULT FALSE,
  related_id TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS refunds (
  id TEXT PRIMARY KEY,
  sub_order_id TEXT NOT NULL REFERENCES sub_orders(id),
  parent_order_id TEXT NOT NULL REFERENCES orders(id),
  customer_user_id TEXT NOT NULL REFERENCES users(id),
  shop_id TEXT NOT NULL REFERENCES shops(id),
  amount NUMERIC(10,2) NOT NULL,
  reason TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('requested', 'approved', 'refunded', 'rejected')),
  admin_note TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS support_tickets (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id),
  user_role TEXT NOT NULL,
  user_name TEXT NOT NULL,
  subject TEXT NOT NULL,
  message TEXT NOT NULL,
  related_order_number TEXT,
  status TEXT NOT NULL CHECK (status IN ('open', 'in_progress', 'resolved')),
  admin_reply TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS audit_logs (
  id TEXT PRIMARY KEY,
  actor_user_id TEXT NOT NULL,
  actor_name TEXT NOT NULL,
  action TEXT NOT NULL,
  entity_type TEXT NOT NULL,
  entity_id TEXT NOT NULL,
  details TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
