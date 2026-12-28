export type UserRole = 'customer' | 'seller' | 'delivery' | 'admin';

export type OrderStatus =
  | 'Pending'
  | 'Confirmed'
  | 'Preparing'
  | 'Ready for Pickup'
  | 'Assigned'
  | 'Picked Up'
  | 'Out for Delivery'
  | 'Delivered'
  | 'Cancelled'
  | 'Refund Initiated'
  | 'Refunded';

export type VerificationStatus = 'pending' | 'verified' | 'rejected' | 'suspended';
export type PaymentMethod = 'COD' | 'UPI' | 'ONLINE';
export type PaymentStatus = 'pending' | 'paid' | 'refund_initiated' | 'refunded' | 'failed';
export type Language = 'en' | 'hi';

export interface User {
  id: string;
  name: string;
  phone: string;
  email?: string;
  role: UserRole;
  passwordHash: string;
  passwordSalt: string;
  preferredLanguage: Language;
  isActive: boolean;
  isDemo?: boolean;
  createdAt: string;
}

export interface CustomerProfile {
  userId: string;
  wishlistShopProductIds: string[];
  recentlyViewedShopProductIds: string[];
  defaultAddressId?: string;
}

export interface Address {
  id: string;
  userId: string;
  label: string;
  recipientName: string;
  phone: string;
  line1: string;
  landmark?: string;
  villageOrTown: string;
  area: string;
  pincode: string;
  isDefault: boolean;
  createdAt: string;
}

export interface SellerProfile {
  userId: string;
  ownerName: string;
  onboardingMethod: 'self-service' | 'assisted';
  verificationStatus: VerificationStatus;
  gstNumber?: string;
  upiId?: string;
  bankAccountLast4?: string;
  createdAt: string;
}

export interface Shop {
  id: string;
  sellerUserId: string;
  name: string;
  nameHi: string;
  slug: string;
  description: string;
  descriptionHi: string;
  categoryId: string;
  phone: string;
  address: string;
  villageOrTown: string;
  area: string;
  pincode: string;
  serviceablePincodes: string[];
  deliveryRadiusKm: number;
  openingTime: string;
  closingTime: string;
  prepTimeMinutes: number;
  isOpen: boolean;
  isFeatured: boolean;
  verificationStatus: VerificationStatus;
  customCommissionRate?: number | null;
  rating: number;
  reviewCount: number;
  imageUrl?: string;
  isDemo?: boolean;
  createdAt: string;
}

export interface DeliveryPartner {
  id: string;
  userId: string;
  name: string;
  phone: string;
  vehicleType: 'bicycle' | 'scooter' | 'motorcycle' | 'e-rickshaw';
  vehicleNumber: string;
  area: string;
  pincode: string;
  isOnline: boolean;
  verificationStatus: VerificationStatus;
  completedDeliveries: number;
  totalEarnings: number;
  incentiveBonus: number;
  rating: number;
  isDemo?: boolean;
  createdAt: string;
}

export interface Category {
  id: string;
  name: string;
  nameHi: string;
  slug: string;
  iconKey: string;
  commissionRate: number;
  commissionRangeLabel: string;
  sortOrder: number;
  isEnabled: boolean;
  imageUrl?: string;
}

export interface Subcategory {
  id: string;
  categoryId: string;
  name: string;
  nameHi: string;
  slug: string;
  sortOrder: number;
  isEnabled: boolean;
}

export interface MasterProduct {
  id: string;
  sku: string;
  name: string;
  nameHi: string;
  brand: string;
  categoryId: string;
  subcategoryId: string;
  description: string;
  descriptionHi: string;
  unit: string;
  imageUrl?: string;
  isApproved: boolean;
  createdBy: 'admin' | 'seller';
  createdAt: string;
}

export interface ShopProduct {
  id: string;
  shopId: string;
  masterProductId: string;
  mrp: number;
  sellingPrice: number;
  stock: number;
  lowStockThreshold: number;
  isAvailable: boolean;
  isBestSeller: boolean;
  isTodayOffer: boolean;
  isNewlyAdded: boolean;
  isSponsored: boolean;
  onboardingMethod: 'self-service' | 'assisted';
  discountLabel?: string;
  rating: number;
  reviewCount: number;
  updatedAt: string;
}

export interface ParentOrder {
  id: string;
  orderNumber: string;
  customerUserId: string;
  addressSnapshot: Omit<Address, 'id' | 'userId' | 'isDefault' | 'createdAt'>;
  deliverySlot: string;
  paymentMethod: PaymentMethod;
  paymentStatus: PaymentStatus;
  couponCode?: string;
  couponDiscount: number;
  itemsSubtotal: number;
  deliveryFeeTotal: number;
  grandTotal: number;
  notes?: string;
  isDemo?: boolean;
  createdAt: string;
}

export interface SubOrderStatusEvent {
  status: OrderStatus;
  note: string;
  actorRole: UserRole | 'system';
  timestamp: string;
}

export interface SubOrder {
  id: string;
  subOrderNumber: string;
  parentOrderId: string;
  customerUserId: string;
  shopId: string;
  deliveryPartnerId?: string;
  status: OrderStatus;
  deliveryOtp: string;
  itemsSubtotal: number;
  couponDiscountShare: number;
  deliveryFee: number;
  totalAmount: number;
  commissionRate: number;
  commissionAmount: number;
  expectedSellerPayout: number;
  partnerDeliveryPayout: number;
  estimatedDeliveryText: string;
  timeline: SubOrderStatusEvent[];
  rejectReason?: string;
  isDemo?: boolean;
  createdAt: string;
  updatedAt: string;
}

export interface OrderItem {
  id: string;
  parentOrderId: string;
  subOrderId: string;
  shopProductId: string;
  masterProductId: string;
  productName: string;
  productNameHi: string;
  unit: string;
  quantity: number;
  unitPrice: number;
  mrp: number;
  lineTotal: number;
}

export interface DeliveryRecord {
  id: string;
  subOrderId: string;
  deliveryPartnerId: string;
  status: 'assigned' | 'accepted' | 'rejected' | 'picked_up' | 'delivered';
  assignedAt: string;
  acceptedAt?: string;
  pickedUpAt?: string;
  deliveredAt?: string;
  partnerEarning: number;
  notes?: string;
}

export interface PaymentRecord {
  id: string;
  parentOrderId: string;
  customerUserId: string;
  method: PaymentMethod;
  amount: number;
  status: PaymentStatus;
  referenceId: string;
  createdAt: string;
  updatedAt: string;
}

export interface CommissionRecord {
  id: string;
  subOrderId: string;
  shopId: string;
  categoryId: string;
  orderSubtotal: number;
  ratePercent: number;
  amount: number;
  status: 'projected' | 'earned' | 'reversed';
  createdAt: string;
  updatedAt: string;
}

export interface SettlementRecord {
  id: string;
  subOrderId: string;
  shopId: string;
  grossAmount: number;
  commissionAmount: number;
  netPayout: number;
  status: 'pending' | 'eligible' | 'paid' | 'reversed';
  payoutReference?: string;
  createdAt: string;
  paidAt?: string;
}

export interface Coupon {
  id: string;
  code: string;
  title: string;
  titleHi: string;
  discountType: 'flat' | 'percent';
  discountValue: number;
  minOrderValue: number;
  maxDiscount: number;
  isActive: boolean;
  expiresAt: string;
  usageCount: number;
}

export interface Review {
  id: string;
  shopId: string;
  masterProductId?: string;
  subOrderId?: string;
  customerUserId: string;
  customerName: string;
  rating: number;
  comment: string;
  createdAt: string;
}

export interface NotificationRecord {
  id: string;
  userId: string;
  title: string;
  message: string;
  isRead: boolean;
  relatedId?: string;
  createdAt: string;
}

export interface RefundRecord {
  id: string;
  subOrderId: string;
  parentOrderId: string;
  customerUserId: string;
  shopId: string;
  amount: number;
  reason: string;
  status: 'requested' | 'approved' | 'refunded' | 'rejected';
  adminNote?: string;
  createdAt: string;
  updatedAt: string;
}

export interface SupportTicket {
  id: string;
  userId: string;
  userRole: UserRole;
  userName: string;
  subject: string;
  message: string;
  relatedOrderNumber?: string;
  status: 'open' | 'in_progress' | 'resolved';
  adminReply?: string;
  createdAt: string;
  updatedAt: string;
}

export interface AuditLog {
  id: string;
  actorUserId: string;
  actorName: string;
  action: string;
  entityType: string;
  entityId: string;
  details: string;
  createdAt: string;
}

export interface DeliverySlot {
  id: string;
  label: string;
  labelHi: string;
  window: string;
  isActive: boolean;
}

export interface ServiceableArea {
  pincode: string;
  town: string;
  villages: string[];
  deliveryFee: number;
  maxRadiusKm: number;
  isActive: boolean;
}

export interface MarketplaceSettings {
  platformName: string;
  tagline: string;
  operatingTown: string;
  district: string;
  state: string;
  defaultDeliveryRadiusKm: number;
  defaultDeliveryFee: number;
  freeDeliveryThreshold: number;
  minimumOrderValue: number;
  partnerBasePayoutPerDrop: number;
  codEnabled: boolean;
  upiEnabled: boolean;
  onlinePaymentEnabled: boolean;
  refundWindowHours: number;
  supportPhone: string;
  supportEmail: string;
  supportWhatsapp: string;
  defaultLanguage: Language;
  promoBannerEn: string;
  promoBannerHi: string;
  promoBannerEnabled: boolean;
  serviceableAreas: ServiceableArea[];
  deliverySlots: DeliverySlot[];
}

export interface MarketplaceDatabase {
  users: User[];
  customerProfiles: CustomerProfile[];
  sellerProfiles: SellerProfile[];
  shops: Shop[];
  deliveryPartners: DeliveryPartner[];
  addresses: Address[];
  categories: Category[];
  subcategories: Subcategory[];
  products: MasterProduct[];
  shopProducts: ShopProduct[];
  orders: ParentOrder[];
  subOrders: SubOrder[];
  orderItems: OrderItem[];
  deliveries: DeliveryRecord[];
  payments: PaymentRecord[];
  commissions: CommissionRecord[];
  settlements: SettlementRecord[];
  coupons: Coupon[];
  reviews: Review[];
  notifications: NotificationRecord[];
  refunds: RefundRecord[];
  supportTickets: SupportTicket[];
  auditLogs: AuditLog[];
  settings: MarketplaceSettings;
}

export interface SafeUser {
  id: string;
  name: string;
  phone: string;
  email?: string;
  role: UserRole;
  preferredLanguage: Language;
  isDemo?: boolean;
  createdAt: string;
}
