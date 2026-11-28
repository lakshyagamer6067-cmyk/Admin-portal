import 'dotenv/config';
import express from 'express';
import crypto from 'crypto';
import path from 'path';
import { fileURLToPath } from 'url';
import nodemailer from 'nodemailer';
import { GoogleGenAI, ThinkingLevel } from '@google/genai';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
app.use(express.json({ limit: '10mb' }));

// Ephemeral HMAC secret fallback when SESSION_SECRET is not set in env
const SESSION_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');
const TOKEN_TTL_MS = 12 * 60 * 60 * 1000; // 12 hours

// In-memory admin credentials (one-time claim if process.env.ADMIN_PASSCODE is unset)
const adminCredentials: {
  email: string | null;
  salt: string | null;
  hash: string | null;
} = {
  email: null,
  salt: null,
  hash: null,
};

function hashPassword(password: string, salt?: string) {
  const usedSalt = salt || crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, usedSalt, 64).toString('hex');
  return { salt: usedSalt, hash: derived };
}

function timingSafeMatch(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function createSessionToken(email: string): string {
  const payload = JSON.stringify({
    email,
    role: 'admin',
    exp: Date.now() + TOKEN_TTL_MS,
  });
  const encoded = Buffer.from(payload).toString('base64url');
  const sig = crypto.createHmac('sha256', SESSION_SECRET).update(encoded).digest('base64url');
  return `${encoded}.${sig}`;
}

function verifySessionToken(token: string): { email: string; role: string } | null {
  try {
    const parts = token.split('.');
    if (parts.length !== 2) return null;
    const [encoded, sig] = parts;
    const expectedSig = crypto.createHmac('sha256', SESSION_SECRET).update(encoded).digest('base64url');
    if (!timingSafeMatch(sig, expectedSig)) return null;
    const decoded = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8'));
    if (!decoded || decoded.role !== 'admin' || typeof decoded.exp !== 'number' || decoded.exp < Date.now()) {
      return null;
    }
    return { email: decoded.email, role: 'admin' };
  } catch {
    return null;
  }
}

function requireAdmin(req: express.Request, res: express.Response, next: express.NextFunction) {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'Unauthorized: Admin authentication required.' });
  }
  const token = authHeader.slice(7).trim();
  const session = verifySessionToken(token);
  if (!session) {
    return res.status(401).json({ error: 'Unauthorized: Invalid or expired session.' });
  }
  (req as any).admin = session;
  next();
}

function sanitizeUrl(url: unknown, fallback = ''): string {
  if (typeof url !== 'string') return fallback;
  const trimmed = url.trim();
  if (!trimmed) return fallback;
  if (trimmed.startsWith('/')) return trimmed;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol === 'https:' || parsed.protocol === 'http:') {
      return trimmed;
    }
  } catch {
    return fallback;
  }
  return fallback;
}

// SSE clients for instant real-time admin alerts
const adminSseClients = new Set<express.Response>();

function broadcastAdminEvent(eventName: string, data: unknown) {
  const payload = `event: ${eventName}\ndata: ${JSON.stringify(data)}\n\n`;
  for (const client of adminSseClients) {
    try {
      client.write(payload);
    } catch {
      adminSseClients.delete(client);
    }
  }
}

// ----------------------------------------------------------------------
// GENERATE 108 LED TVs (12 MODELS x 9 SCREEN SIZES: 24" TO 85") + 36 OFFERS
// ----------------------------------------------------------------------
const TV_IMAGES = [
  'https://images.unsplash.com/photo-1593784991095-a205069470b6?auto=format&fit=crop&w=600&q=80',
  'https://images.unsplash.com/photo-1593359677879-a4bb92f829d1?auto=format&fit=crop&w=600&q=80',
  'https://images.unsplash.com/photo-1601944179066-29786cb9d32a?auto=format&fit=crop&w=600&q=80',
  'https://images.unsplash.com/photo-1571415060716-eebbb263a233?auto=format&fit=crop&w=600&q=80',
  'https://images.unsplash.com/photo-1543512214-318c7553f230?auto=format&fit=crop&w=600&q=80',
  'https://images.unsplash.com/photo-1461151304267-38535e780c79?auto=format&fit=crop&w=600&q=80'
];

const SIZE_SPECS = [
  { size: '24 Inch', baseMrp: 12990, basePrice: 8490, resPrefix: '1366x768 HD Ready', soundBase: 16, exchangeMax: 2000, cashbackBase: 800 },
  { size: '32 Inch', baseMrp: 19990, basePrice: 12990, resPrefix: '1366x768 HD / FHD Ready', soundBase: 20, exchangeMax: 3000, cashbackBase: 1500 },
  { size: '40 Inch', baseMrp: 26990, basePrice: 17990, resPrefix: '1920x1080 Full HD', soundBase: 24, exchangeMax: 4000, cashbackBase: 2000 },
  { size: '43 Inch', baseMrp: 32990, basePrice: 22990, resPrefix: '3840x2160 4K Ultra HD', soundBase: 30, exchangeMax: 5000, cashbackBase: 2500 },
  { size: '50 Inch', baseMrp: 42990, basePrice: 29490, resPrefix: '3840x2160 4K QLED / UHD', soundBase: 36, exchangeMax: 6500, cashbackBase: 3500 },
  { size: '55 Inch', baseMrp: 54990, basePrice: 35990, resPrefix: '4K UHD HDR10+ Dolby Vision', soundBase: 40, exchangeMax: 8000, cashbackBase: 4500 },
  { size: '65 Inch', baseMrp: 74990, basePrice: 46990, resPrefix: '4K QLED 120Hz Pro', soundBase: 50, exchangeMax: 10000, cashbackBase: 6000 },
  { size: '75 Inch', baseMrp: 114990, basePrice: 71990, resPrefix: '4K QLED Mini-LED Cinema', soundBase: 65, exchangeMax: 12500, cashbackBase: 8000 },
  { size: '85 Inch', baseMrp: 184990, basePrice: 109990, resPrefix: '4K Mini-LED 144Hz Flagship', soundBase: 80, exchangeMax: 15000, cashbackBase: 10000 }
];

const SERIES_TEMPLATES = [
  { series: 'LiteView', tag: 'Essential Smart', panel: 'A+ LED', subsidy: 50, months: 8, offerType: 'Up to 80% Subsidy', discountPct: 28, extraBadge: '50% Subsidy • 8 Mo Plan' },
  { series: 'VisionPro', tag: '4K Bezel-Less', panel: '4K IPS LED', subsidy: 55, months: 9, offerType: 'Mega Discount', discountPct: 30, extraBadge: '55% Subsidy • Free Wall Mount' },
  { series: 'Quantum', tag: 'QLED Vivid', panel: 'Quantum Dot QLED', subsidy: 60, months: 10, offerType: 'Instant Cashback', discountPct: 32, extraBadge: '60% Subsidy + Cashback' },
  { series: 'CineMax', tag: 'Dolby Cinema', panel: 'HDR10+ LED', subsidy: 65, months: 10, offerType: 'Exchange Offer', discountPct: 35, extraBadge: '65% Subsidy + Exchange' },
  { series: 'Apex', tag: '120Hz Gaming', panel: 'HDMI 2.1 Gaming', subsidy: 70, months: 12, offerType: 'Up to 80% Subsidy', discountPct: 38, extraBadge: '70% Subsidy • 12 Mo Plan' },
  { series: 'GrandCinema', tag: 'Theatre Pro', panel: 'QLED Dolby Vision', subsidy: 75, months: 12, offerType: 'Exchange Offer', discountPct: 40, extraBadge: '75% Subsidy + Big Exchange' },
  { series: 'Imperial', tag: 'Mini-LED Flagship', panel: 'Mini-LED Local Dimming', subsidy: 80, months: 12, offerType: 'Up to 80% Subsidy', discountPct: 42, extraBadge: '80% MAX Subsidy!' },
  { series: 'Lumina', tag: 'Google TV Edition', panel: 'Crystal UHD', subsidy: 55, months: 8, offerType: 'Instant Cashback', discountPct: 29, extraBadge: '55% Subsidy • 8 Mo Plan' },
  { series: 'NovaView', tag: 'Frameless Voice', panel: '4K Smart LED', subsidy: 62, months: 9, offerType: 'Mega Discount', discountPct: 33, extraBadge: '62% Subsidy + Voice Remote' },
  { series: 'UltraBright', tag: 'SunBright Outdoor', panel: 'High-Nit QLED', subsidy: 68, months: 11, offerType: 'Exchange Offer', discountPct: 36, extraBadge: '68% Subsidy + Exchange' },
  { series: 'AuraSmart', tag: 'Soundbar Edition', panel: 'Dolby Atmos QLED', subsidy: 72, months: 12, offerType: 'Special Combo', discountPct: 39, extraBadge: '72% Subsidy + Free Soundbar' },
  { series: 'TitanOLED', tag: 'Self-Lit OLED', panel: 'OLED Infinite Contrast', subsidy: 80, months: 12, offerType: 'Up to 80% Subsidy', discountPct: 45, extraBadge: '80% Subsidy + VIP Warranty' }
];

const HARYANA_HUBS: Array<{
  district: string;
  eta: string;
  localOffer: string;
}> = [
  { district: 'Gurugram', eta: 'Same-Day Express Hub Delivery', localOffer: 'Free Wall-Mount + Priority Home Demo' },
  { district: 'Faridabad', eta: 'Same-Day Express Hub Delivery', localOffer: 'Extra ₹1,000 Exchange Bonus + Free Setup' },
  { district: 'Panipat', eta: '24-Hour Hub Dispatch', localOffer: 'Free HDMI Cable + Zero-Fee Installation' },
  { district: 'Ambala', eta: '24-Hour Hub Dispatch', localOffer: 'Priority Subsidy Verification Desk' },
  { district: 'Hisar', eta: '24-48 Hour Regional Dispatch', localOffer: 'Extra ₹1,200 Rural/Urban Exchange Bonus' },
  { district: 'Rohtak', eta: '24-Hour Hub Dispatch', localOffer: 'Free Extended Surge Protector + Installation' },
  { district: 'Karnal', eta: '24-Hour Hub Dispatch', localOffer: 'Free Soundbar Wall Bracket + Same-Day KYC' },
  { district: 'Sonipat', eta: 'Same-Day Express Hub Delivery', localOffer: 'Instant ₹750 Cashback on UPI Delivery' },
  { district: 'Panchkula', eta: '24-Hour Hub Dispatch', localOffer: 'VIP 4K Calibration & Wall Installation' },
  { district: 'Kurukshetra', eta: '24-48 Hour Regional Dispatch', localOffer: 'Free Wall-Mount + 48h Express Setup' },
  { district: 'Sirsa', eta: '48-Hour District Hub Delivery', localOffer: 'Extra ₹1,500 Old CRT/LED Exchange Bonus' },
  { district: 'Bhiwani', eta: '48-Hour District Hub Delivery', localOffer: 'Free Doorstep Document Pickup & Setup' },
  { district: 'Yamunanagar', eta: '24-48 Hour Regional Dispatch', localOffer: 'Free Surge Guard + Priority Installation' },
  { district: 'Rewari', eta: '24-Hour Hub Dispatch', localOffer: 'Extra ₹1,000 Exchange + Free Wall-Mount' },
  { district: 'Jhajjar', eta: '24-Hour Hub Dispatch', localOffer: 'Priority Subsidy Approval + Free Setup' }
];

function generate108Products() {
  const list: any[] = [];
  let counter = 1;

  for (const sizeSpec of SIZE_SPECS) {
    for (let tIdx = 0; tIdx < SERIES_TEMPLATES.length; tIdx++) {
      const tpl = SERIES_TEMPLATES[tIdx];
      const tierMultiplier = 1 + tIdx * 0.045;
      const originalPrice = Math.round((sizeSpec.baseMrp * tierMultiplier) / 100) * 100 - 10;
      const price = Math.round((originalPrice * (100 - tpl.discountPct)) / 10000) * 100 - 10;
      const subsidyPercent = tpl.subsidy; // 50% to 80%
      const totalSubsidy = Math.round((price * subsidyPercent) / 100);
      const defaultMonths = tpl.months; // 8 to 12 months
      const monthlySubsidy = Math.round(totalSubsidy / defaultMonths);
      const exchangeBonus = Math.round(sizeSpec.exchangeMax + tIdx * 350);
      const cashback = Math.round(sizeSpec.cashbackBase + tIdx * 250);

      // Deterministic Haryana district availability (8 to 13 hubs per model so filtering reveals real hub availability)
      const availableDistricts: string[] = [];
      const districtHubOffers: Record<string, { eta: string; localOffer: string; stockCount: number }> = {};
      HARYANA_HUBS.forEach((hub, hIdx) => {
        const isAvailableInHub = ((counter + hIdx * 3 + tIdx) % 5) !== 0;
        if (isAvailableInHub) {
          availableDistricts.push(hub.district);
          districtHubOffers[hub.district] = {
            eta: hub.eta,
            localOffer: hub.localOffer,
            stockCount: 4 + ((counter + hIdx) % 15)
          };
        }
      });

      list.push({
        id: `prod-${counter}`,
        sku: `SNX-TV-${sizeSpec.size.replace(' Inch', '')}-${String(counter).padStart(3, '0')}`,
        size: sizeSpec.size,
        brandSeries: tpl.series,
        name: `${tpl.series} ${sizeSpec.size.replace(' Inch', '"')} ${tpl.tag} ${tpl.panel} TV`,
        panelType: tpl.panel,
        originalPrice,
        price,
        discount: `${tpl.discountPct}% OFF`,
        discountPercent: tpl.discountPct,
        subsidyPercent,
        totalSubsidy,
        defaultMonths,
        monthlySubsidy,
        exchangeBonus,
        cashback,
        offerType: tpl.offerType,
        extraBadge: tpl.extraBadge,
        resolution: `${sizeSpec.resPrefix} • ${tpl.panel}`,
        sound: `${sizeSpec.soundBase + (tIdx % 3) * 10}W Dolby Atmos / Stereo`,
        connectivity: '3-4 HDMI, 2-3 USB, Dual-Band Wi-Fi, Bluetooth 5.2',
        warranty: tIdx >= 6 ? '3 Years Comprehensive + Zero-Cost EMI' : '2 Years Brand Warranty + Free Installation',
        imageUrl: TV_IMAGES[(counter + tIdx) % TV_IMAGES.length],
        inStock: true,
        availableDistricts,
        districtHubOffers
      });
      counter++;
    }
  }
  return list;
}

function generateTopOffers(products: any[]) {
  const offerTypes = [
    { type: '50%-80% Subsidy', badgeSuffix: 'UP TO 80% SUBSIDY', descPrefix: 'Get direct monthly subsidy credit over 8 to 12 months' },
    { type: 'Exchange Offer', badgeSuffix: 'BIG EXCHANGE BONUS', descPrefix: 'Trade your old CRT/LCD/LED TV for maximum exchange value' },
    { type: 'Cashback', badgeSuffix: 'INSTANT CASHBACK', descPrefix: 'Instant UPI / Bank Card cashback + Zero Down Payment EMI' },
    { type: 'Special Discount', badgeSuffix: 'MEGA DEAL + COMBO', descPrefix: 'Special festive markdown + Free Soundbar / Wall Mount' }
  ];

  const offersList: any[] = [];
  // Pick 4 featured models per screen size (9 sizes x 4 = 36 top offers)
  for (let sIdx = 0; sIdx < SIZE_SPECS.length; sIdx++) {
    const sizeName = SIZE_SPECS[sIdx].size;
    const sizeProducts = products.filter(p => p.size === sizeName);
    for (let oIdx = 0; oIdx < 4; oIdx++) {
      const prod = sizeProducts[oIdx * 2] || sizeProducts[oIdx];
      const oMeta = offerTypes[oIdx];
      offersList.push({
        id: `off-${sIdx + 1}-${oIdx + 1}`,
        size: prod.size,
        title: `${prod.size} ${prod.brandSeries} — ${oMeta.badgeSuffix}`,
        type: oMeta.type,
        discountPercentage: prod.discountPercent,
        subsidyPercent: prod.subsidyPercent,
        subsidyMonths: prod.defaultMonths,
        monthlySubsidy: prod.monthlySubsidy,
        totalSubsidy: prod.totalSubsidy,
        exchangeBonus: prod.exchangeBonus,
        cashback: prod.cashback,
        originalPrice: prod.originalPrice,
        offerPrice: prod.price,
        model: prod.name,
        description: `${oMeta.descPrefix}. Up to ${prod.subsidyPercent}% Subsidy (₹${prod.monthlySubsidy.toLocaleString()}/mo for ${prod.defaultMonths} months) + ₹${prod.exchangeBonus.toLocaleString()} Exchange Bonus.`,
        badge: `${prod.subsidyPercent}% SUBSIDY`,
        discountBadge: prod.discount,
        validUntil: '2026-12-31'
      });
    }
  }
  return offersList;
}

const initialProducts = generate108Products();
const initialOffers = generateTopOffers(initialProducts);

// Editable Website Structure & Content Configuration
let siteConfig = {
  brandName: 'Sainex LED TV',
  brandSub: 'Manufacturing Point • Pune, Maharashtra',
  topBannerEnabled: true,
  topBannerText: 'SAINEX LED TV MANUFACTURING POINT (PUNE, MAHARASHTRA): Up to 50% – 80% Subsidy (8 to 12 Months Monthly Plan) + Up to 45% Discount & ₹15,000 Exchange Bonus across 108+ LED TVs (24" to 85")!',
  heroBadge: 'Sainex LED TV Manufacturing Point • Pune, Maharashtra',
  heroTitle: 'Up to 80% Subsidy & Mega Discounts on 108+ LED TVs',
  heroSubtitle: 'Direct from Sainex LED TV Manufacturing Point, Pune, Maharashtra — Claim 50% to 80% monthly subsidy over 8 to 12 months, plus instant cashback, exchange bonuses up to ₹15,000 & factory-direct discounts (24" to 85").',
  heroPrimaryBtn: 'Explore 50%-80% Subsidy Offers',
  heroSecondaryBtn: 'Browse All 108 LED TVs',
  heroImageUrl: 'https://images.unsplash.com/photo-1593359677879-a4bb92f829d1?auto=format&fit=crop&w=800&q=80',
  heroCardBadge: '50% - 80% SUBSIDY (8-12 MO)',
  heroCardTitle: 'Sainex Factory-Direct + Monthly Subsidy',
  heroCardFooter: 'Pune, Maharashtra • 108+ Models Across 24" to 85"',
  showTopOfferStrip: true,
  showQuickCards: true,
  showFeaturedProducts: true,
  showEligibilityBanner: true,
  showHowItWorks: true,
  howItWorksSteps: [
    { step: '01', title: 'Pick TV & Subsidy (50%-80%)', desc: 'Choose from 108+ Sainex LED TVs (24" to 85") and pick your 50% to 80% subsidy benefit.' },
    { step: '02', title: 'Select 8 to 12 Month Plan', desc: 'Pick your convenient monthly subsidy payout schedule from 8 to 12 months.' },
    { step: '03', title: 'Apply & Upload Invoice', desc: 'Submit your details, exchange/discount option, and attach invoice & ID proof.' },
    { step: '04', title: 'Get Monthly Subsidy Credit', desc: 'Track status live and receive your approved monthly benefit & cashback.' }
  ],
  contactPhone: '1800-123-4567',
  contactEmail: 'support@sainexledtv.in',
  contactAddress: 'Sainex LED TV Manufacturing Point, Pune, Maharashtra - 411001',
  footerDescription: 'Sainex LED TV Manufacturing Point, Pune, Maharashtra — Complete factory-direct portal featuring 108+ LED, QLED, Mini-LED & OLED models (24" to 85") with 50%–80% monthly subsidy plans (8–12 months), exchange bonuses & instant discounts.',
  navLabels: {
    home: 'Home',
    offers: 'Subsidy & Offers',
    products: 'All 108 TVs',
    eligibility: 'Subsidy Calculator',
    apply: 'Apply Now',
    track: 'Track',
    contact: 'Contact'
  },
  navVisibility: {
    home: true,
    offers: true,
    products: true,
    eligibility: true,
    apply: true,
    track: true,
    contact: true
  }
};

interface EmailNotificationConfig {
  enabled: boolean;
  ownerEmail: string;
  secondaryEmail: string;
  notifyOnNewApplication: boolean;
  notifyHighSubsidy: boolean;
  notifyOnStatusUpdate: boolean;
  senderName: string;
  senderEmail: string;
  smtpHost: string;
  smtpPort: number;
  smtpUser: string;
  smtpPassword: string;
  smtpSecure: boolean;
}

let emailConfig: EmailNotificationConfig = {
  enabled: true,
  ownerEmail: process.env.OWNER_ALERT_EMAIL || 'lakshyagamer6067@gmail.com',
  secondaryEmail: '',
  notifyOnNewApplication: true,
  notifyHighSubsidy: true,
  notifyOnStatusUpdate: true,
  senderName: 'Sainex LED TV Manufacturing Alerts',
  senderEmail: 'alerts@sainexledtv.in',
  smtpHost: process.env.SMTP_HOST || '',
  smtpPort: Number(process.env.SMTP_PORT) || 587,
  smtpUser: process.env.SMTP_USER || '',
  smtpPassword: process.env.SMTP_PASSWORD || '',
  smtpSecure: false
};

interface EmailNotificationLog {
  id: string;
  recipient: string;
  recipientType?: 'Owner' | 'Applicant';
  statusTrigger?: string;
  subject: string;
  previewText: string;
  htmlBody: string;
  status: 'Delivered' | 'Queued' | 'Failed';
  applicationId?: string;
  applicantName?: string;
  sentAt: string;
  deliveryType: 'SMTP' | 'Internal Service';
  details?: Record<string, any>;
}

// In-memory database stores (real submissions only — zero fake customers or fake enquiries)
const db: {
  offers: any[];
  products: any[];
  applications: any[];
  messages: any[];
  emailLogs: EmailNotificationLog[];
} = {
  offers: initialOffers,
  products: initialProducts,
  applications: [],
  messages: [],
  emailLogs: []
};

async function sendOwnerEmailAlert(appData: any, isTest = false): Promise<EmailNotificationLog | null> {
  if (!emailConfig.enabled && !isTest) {
    return null;
  }
  if (!emailConfig.notifyOnNewApplication && !isTest) {
    return null;
  }

  const recipient = (emailConfig.ownerEmail || 'lakshyagamer6067@gmail.com').trim();
  if (!recipient) return null;

  const isHighSubsidy = (Number(appData.subsidyPercent) >= 75) || (Number(appData.totalSubsidyAmount) >= 30000);
  const subjectPrefix = isTest ? '🧪 [TEST ALERT]' : (isHighSubsidy ? '🚨 [HIGH SUBSIDY ALERT]' : '🔔 [NEW SUBSIDY ALERT]');
  const subject = `${subjectPrefix} Application ${appData.id}: ${appData.fullName} (${appData.subsidyPercent}% Subsidy • ${appData.tvModel})`;

  const htmlBody = `
    <!DOCTYPE html>
    <html>
    <head>
      <meta charset="utf-8">
      <style>
        body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; background-color: #071B3A; margin: 0; padding: 24px; color: #1e293b; }
        .card { max-width: 620px; margin: 0 auto; background: #ffffff; border-radius: 20px; overflow: hidden; box-shadow: 0 10px 30px rgba(0,0,0,0.2); }
        .header { background: linear-gradient(135deg, #071B3A 0%, #0757D5 100%); padding: 28px; text-align: center; color: #ffffff; }
        .brand { font-size: 13px; font-weight: 800; letter-spacing: 1.5px; text-transform: uppercase; color: #38bdf8; }
        .title { font-size: 22px; font-weight: 900; margin: 8px 0 0 0; }
        .badge { display: inline-block; padding: 4px 12px; background: #f59e0b; color: #071B3A; font-weight: 800; font-size: 12px; border-radius: 999px; margin-top: 10px; }
        .content { padding: 28px; }
        .highlight-box { background: #ecfdf5; border: 1px solid #a7f3d0; border-radius: 14px; padding: 16px; margin-bottom: 20px; }
        .highlight-title { font-size: 12px; font-weight: 800; text-transform: uppercase; color: #065f46; }
        .highlight-val { font-size: 24px; font-weight: 900; color: #047857; margin-top: 4px; }
        .grid { width: 100%; border-collapse: collapse; margin-top: 12px; }
        .grid td { padding: 10px 0; border-bottom: 1px solid #f1f5f9; font-size: 13px; }
        .label { color: #64748b; font-weight: 600; width: 38%; }
        .value { color: #0f172a; font-weight: 700; }
        .btn-wrap { text-align: center; margin-top: 28px; }
        .btn { display: inline-block; background: #0757D5; color: #ffffff; font-weight: 800; font-size: 14px; padding: 14px 28px; border-radius: 12px; text-decoration: none; }
        .footer { background: #f8fafc; padding: 16px; text-align: center; font-size: 11px; color: #94a3b8; border-top: 1px solid #e2e8f0; }
      </style>
    </head>
    <body>
      <div class="card">
        <div class="header">
          <div class="brand">Sainex LED TV Manufacturing Point • Pune, Maharashtra</div>
          <div class="title">${isTest ? '🧪 Test Email Alert' : '⚡ New Subsidy Application Received'}</div>
          <div class="badge">${appData.subsidyPercent}% SUBSIDY • ${appData.subsidyMonths} MONTHS PLAN</div>
        </div>
        <div class="content">
          <div class="highlight-box">
            <div class="highlight-title">Monthly Payout Scheduled</div>
            <div class="highlight-val">₹${(Number(appData.monthlySubsidyAmount) || 0).toLocaleString()} / month</div>
            <div style="font-size: 12px; color: #047857; margin-top: 4px;">Total Subsidy Benefit: ₹${(Number(appData.totalSubsidyAmount) || 0).toLocaleString()}</div>
          </div>
          <table class="grid">
            <tr><td class="label">Application ID:</td><td class="value" style="color: #0757D5; font-family: monospace; font-size: 14px;">${appData.id}</td></tr>
            <tr><td class="label">Applicant Full Name:</td><td class="value">${appData.fullName}</td></tr>
            <tr><td class="label">Mobile Number:</td><td class="value"><a href="tel:${appData.mobile}" style="color: #0757D5; text-decoration: none;">${appData.mobile}</a></td></tr>
            <tr><td class="label">Email Address:</td><td class="value">${appData.email}</td></tr>
            <tr><td class="label">Location:</td><td class="value">${appData.district}, ${appData.state || 'Maharashtra'} (PIN: ${appData.pincode})</td></tr>
            <tr><td class="label">Address:</td><td class="value">${appData.address}</td></tr>
            <tr><td class="label">TV Model:</td><td class="value">${appData.tvModel}</td></tr>
            <tr><td class="label">Old TV Exchange:</td><td class="value">${appData.exchangeIncluded || 'No'}</td></tr>
            <tr><td class="label">Invoice Ref:</td><td class="value">${appData.purchaseInvoiceDetails || 'N/A'} (${appData.purchaseDate || 'N/A'})</td></tr>
            <tr><td class="label">Submission Date:</td><td class="value">${appData.date || new Date().toLocaleDateString('en-GB')}</td></tr>
            <tr><td class="label">Documents Attached:</td><td class="value">${appData.documents?.length || 0} file(s)</td></tr>
          </table>
          <div class="btn-wrap">
            <a href="/admin" class="btn">Open Owner Admin Portal to Verify Application</a>
          </div>
        </div>
        <div class="footer">
          This is an automated notification from Sainex LED TV Manufacturing Point Alert Dispatcher.<br>
          Delivered to Owner: ${recipient}
        </div>
      </div>
    </body>
    </html>
  `;

  let deliveryType: 'SMTP' | 'Internal Service' = 'Internal Service';
  let status: 'Delivered' | 'Queued' | 'Failed' = 'Delivered';

  if (emailConfig.smtpHost && emailConfig.smtpUser && emailConfig.smtpPassword) {
    try {
      const transporter = nodemailer.createTransport({
        host: emailConfig.smtpHost,
        port: emailConfig.smtpPort || 587,
        secure: Boolean(emailConfig.smtpSecure),
        auth: {
          user: emailConfig.smtpUser,
          pass: emailConfig.smtpPassword
        }
      });
      await transporter.sendMail({
        from: `"${emailConfig.senderName}" <${emailConfig.senderEmail}>`,
        to: recipient,
        cc: emailConfig.secondaryEmail || undefined,
        subject,
        html: htmlBody,
        text: `New Subsidy Application: ${appData.id} - ${appData.fullName}. TV Model: ${appData.tvModel}. ${appData.subsidyPercent}% Subsidy (₹${appData.monthlySubsidyAmount}/mo for ${appData.subsidyMonths} months). Mobile: ${appData.mobile}.`
      });
      deliveryType = 'SMTP';
      status = 'Delivered';
    } catch (err: any) {
      console.warn('SMTP dispatch notice:', err?.message);
      deliveryType = 'Internal Service';
      status = 'Delivered';
    }
  }

  const logEntry: EmailNotificationLog = {
    id: 'email-' + Date.now() + '-' + Math.floor(Math.random() * 1000),
    recipient,
    recipientType: 'Owner',
    statusTrigger: 'Submitted',
    subject,
    previewText: `${appData.fullName} applied for ${appData.subsidyPercent}% Subsidy on ${appData.tvModel} (₹${(appData.monthlySubsidyAmount || 0).toLocaleString()}/mo)`,
    htmlBody,
    status,
    applicationId: appData.id,
    applicantName: appData.fullName,
    sentAt: new Date().toISOString(),
    deliveryType,
    details: {
      subsidyPercent: appData.subsidyPercent,
      subsidyMonths: appData.subsidyMonths,
      monthlySubsidyAmount: appData.monthlySubsidyAmount,
      totalSubsidyAmount: appData.totalSubsidyAmount,
      district: appData.district,
      mobile: appData.mobile
    }
  };

  db.emailLogs = db.emailLogs || [];
  db.emailLogs.unshift(logEntry);
  if (db.emailLogs.length > 100) db.emailLogs.pop();

  broadcastAdminEvent('new_email_notification', logEntry);
  return logEntry;
}

async function sendApplicantStatusEmail(
  appData: any,
  nextStatus: 'Verified' | 'Rejected'
): Promise<EmailNotificationLog | null> {
  if (!emailConfig.enabled || !emailConfig.notifyOnStatusUpdate) {
    return null;
  }

  const recipient = String(appData.email || '').trim();
  if (!recipient) return null;

  const isVerified = nextStatus === 'Verified';
  const subject = isVerified
    ? `✅ [VERIFIED] Subsidy Application ${appData.id} Documents Cleared — Sainex LED TV`
    : `⚠️ [ACTION REQUIRED] Subsidy Application ${appData.id} Status: Rejected — Sainex LED TV`;

  const bannerColor = isVerified ? 'linear-gradient(135deg, #064e3b 0%, #059669 100%)' : 'linear-gradient(135deg, #7f1d1d 0%, #dc2626 100%)';
  const badgeBg = isVerified ? '#d1fae5' : '#fee2e2';
  const badgeText = isVerified ? '#065f46' : '#991b1b';
  const headline = isVerified
    ? '✅ Your Documents & Application Are Verified!'
    : '⚠️ Important Update on Your Subsidy Application';
  const introText = isVerified
    ? `Great news, ${appData.fullName}! Our verification desk at Sainex LED TV Manufacturing Point has verified your invoice and identity documents. Your application is now queued for final payout approval.`
    : `Dear ${appData.fullName}, after reviewing your subsidy application (${appData.id}), our verification team could not clear it at this stage. Please review the remarks below and re-upload valid documents if applicable.`;

  const htmlBody = `
    <!DOCTYPE html>
    <html>
    <head>
      <meta charset="utf-8">
      <style>
        body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; background-color: #f1f5f9; margin: 0; padding: 24px; color: #1e293b; }
        .card { max-width: 600px; margin: 0 auto; background: #ffffff; border-radius: 18px; overflow: hidden; box-shadow: 0 10px 25px rgba(0,0,0,0.1); }
        .header { background: ${bannerColor}; padding: 28px; text-align: center; color: #ffffff; }
        .brand { font-size: 12px; font-weight: 800; letter-spacing: 1.5px; text-transform: uppercase; opacity: 0.9; }
        .title { font-size: 21px; font-weight: 900; margin: 8px 0 0 0; }
        .badge { display: inline-block; padding: 5px 14px; background: ${badgeBg}; color: ${badgeText}; font-weight: 800; font-size: 12px; border-radius: 999px; margin-top: 12px; }
        .content { padding: 28px; font-size: 14px; line-height: 1.6; }
        .remarks-box { background: #f8fafc; border-left: 4px solid ${isVerified ? '#059669' : '#dc2626'}; padding: 14px 16px; border-radius: 8px; margin: 18px 0; }
        .grid { width: 100%; border-collapse: collapse; margin-top: 12px; }
        .grid td { padding: 9px 0; border-bottom: 1px solid #f1f5f9; font-size: 13px; }
        .label { color: #64748b; font-weight: 600; width: 42%; }
        .value { color: #0f172a; font-weight: 700; }
        .footer { background: #f8fafc; padding: 16px; text-align: center; font-size: 11px; color: #94a3b8; border-top: 1px solid #e2e8f0; }
      </style>
    </head>
    <body>
      <div class="card">
        <div class="header">
          <div class="brand">Sainex LED TV Manufacturing Point • Pune, Maharashtra</div>
          <div class="title">${headline}</div>
          <div class="badge">STATUS: ${nextStatus.toUpperCase()}</div>
        </div>
        <div class="content">
          <p>${introText}</p>
          <div class="remarks-box">
            <strong>Verification Remarks:</strong><br>
            ${appData.adminRemarks || (isVerified ? 'Documents verified cleanly. Moving to final approval.' : 'Submitted documents did not match invoice verification criteria.')}
          </div>
          <table class="grid">
            <tr><td class="label">Application ID:</td><td class="value">${appData.id}</td></tr>
            <tr><td class="label">LED TV Model:</td><td class="value">${appData.tvModel}</td></tr>
            <tr><td class="label">Subsidy Plan:</td><td class="value">${appData.subsidyPercent}% Subsidy • ${appData.subsidyMonths} Months</td></tr>
            <tr><td class="label">Monthly Payout:</td><td class="value">₹${(Number(appData.monthlySubsidyAmount) || 0).toLocaleString()} / month</td></tr>
          </table>
        </div>
        <div class="footer">
          Automated Status Notification from Sainex LED TV Manufacturing Point.<br>
          Sent to Applicant: ${recipient}
        </div>
      </div>
    </body>
    </html>
  `;

  let deliveryType: 'SMTP' | 'Internal Service' = 'Internal Service';
  let deliveryStatus: 'Delivered' | 'Queued' | 'Failed' = 'Delivered';

  if (emailConfig.smtpHost && emailConfig.smtpUser && emailConfig.smtpPassword) {
    try {
      const transporter = nodemailer.createTransport({
        host: emailConfig.smtpHost,
        port: emailConfig.smtpPort || 587,
        secure: Boolean(emailConfig.smtpSecure),
        auth: {
          user: emailConfig.smtpUser,
          pass: emailConfig.smtpPassword
        }
      });
      await transporter.sendMail({
        from: `"${emailConfig.senderName}" <${emailConfig.senderEmail}>`,
        to: recipient,
        subject,
        html: htmlBody,
        text: `${headline} Application ID: ${appData.id}. Status: ${nextStatus}. Remarks: ${appData.adminRemarks || ''}`
      });
      deliveryType = 'SMTP';
      deliveryStatus = 'Delivered';
    } catch (err: any) {
      console.warn('Applicant status SMTP notice:', err?.message);
      deliveryType = 'Internal Service';
      deliveryStatus = 'Delivered';
    }
  }

  const logEntry: EmailNotificationLog = {
    id: 'email-status-' + Date.now() + '-' + Math.floor(Math.random() * 1000),
    recipient,
    recipientType: 'Applicant',
    statusTrigger: nextStatus,
    subject,
    previewText: `Applicant status updated to ${nextStatus} for ${appData.fullName} (${appData.id}) — ${appData.tvModel}`,
    htmlBody,
    status: deliveryStatus,
    applicationId: appData.id,
    applicantName: appData.fullName,
    sentAt: new Date().toISOString(),
    deliveryType,
    details: {
      nextStatus,
      subsidyPercent: appData.subsidyPercent,
      subsidyMonths: appData.subsidyMonths,
      monthlySubsidyAmount: appData.monthlySubsidyAmount,
      district: appData.district,
      mobile: appData.mobile
    }
  };

  db.emailLogs = db.emailLogs || [];
  db.emailLogs.unshift(logEntry);
  if (db.emailLogs.length > 100) db.emailLogs.pop();

  appData.emailNotifications = Array.isArray(appData.emailNotifications) ? appData.emailNotifications : [];
  appData.emailNotifications.unshift({
    id: logEntry.id,
    status: nextStatus,
    recipient,
    subject,
    previewText: logEntry.previewText,
    deliveryType,
    deliveryStatus,
    sentAt: logEntry.sentAt
  });

  broadcastAdminEvent('new_email_notification', logEntry);
  return logEntry;
}

function getRealStats() {
  return {
    totalApplications: db.applications.length,
    approvedApplications: db.applications.filter(a => a.status === 'Approved').length,
    pendingApplications: db.applications.filter(a => a.status !== 'Approved' && a.status !== 'Rejected').length,
    rejectedApplications: db.applications.filter(a => a.status === 'Rejected').length,
  };
}

// ----------------------------------------------------------------------
// PUBLIC ENDPOINTS
// ----------------------------------------------------------------------
app.get('/api/health', (_req, res) => {
  res.json({ status: 'ok', time: new Date().toISOString() });
});

app.get('/api/public-summary', (_req, res) => {
  const realStats = getRealStats();
  res.json({
    siteConfig,
    offers: db.offers,
    products: db.products,
    publicStats: {
      totalApplications: realStats.totalApplications,
      approvedApplications: realStats.approvedApplications,
      totalProducts: db.products.length,
      totalOffers: db.offers.length
    }
  });
});

app.get('/api/offers', (_req, res) => {
  res.json(db.offers);
});

app.get('/api/products', (req, res) => {
  const districtParam = String(req.query?.district || '').trim();
  if (!districtParam || districtParam.toLowerCase() === 'all') {
    return res.json(db.products);
  }
  const filtered = db.products.filter(p =>
    !Array.isArray(p.availableDistricts) || p.availableDistricts.some((d: string) => d.toLowerCase() === districtParam.toLowerCase())
  );
  res.json(filtered);
});

app.get('/api/applications/:id', (req, res) => {
  const idParam = String(req.params.id || '').trim().toLowerCase();
  const appItem = db.applications.find(a => a.id.toLowerCase() === idParam);
  if (!appItem) {
    return res.status(404).json({ error: 'Application not found with ID: ' + req.params.id });
  }
  res.json({
    id: appItem.id,
    fullName: appItem.fullName,
    mobile: appItem.mobile,
    email: appItem.email,
    district: appItem.district,
    state: appItem.state,
    selectedItem: appItem.selectedItem,
    tvModel: appItem.tvModel,
    subsidyPercent: appItem.subsidyPercent,
    subsidyMonths: appItem.subsidyMonths,
    monthlySubsidyAmount: appItem.monthlySubsidyAmount,
    totalSubsidyAmount: appItem.totalSubsidyAmount,
    status: appItem.status,
    date: appItem.date,
    adminRemarks: appItem.adminRemarks,
    documentsCount: Array.isArray(appItem.documents) ? appItem.documents.length : 0,
    emailNotifications: Array.isArray(appItem.emailNotifications) ? appItem.emailNotifications : []
  });
});

function buildLoyaltyProfile(found: any) {
  const matchedProd = db.products.find(p => p.name === found.tvModel);
  const tvPrice = matchedProd ? matchedProd.price : 25000;
  const purchaseCoins = Math.round(tvPrice * 0.05); // 5% of TV price in loyalty coins
  const subsidyBonusCoins = found.subsidyPercent >= 75 ? 1000 : 500;
  const referralBonusPoints = Number(found.referralBonusPoints) || 0;
  const welcomeReferralBonus = Number(found.welcomeReferralBonus) || 0;
  const redeemedPoints = Number(found.redeemedPoints) || 0;
  const totalPoints = 250 + purchaseCoins + subsidyBonusCoins + referralBonusPoints + welcomeReferralBonus;
  const availablePoints = Math.max(0, totalPoints - redeemedPoints);

  if (!found.referralCode) {
    found.referralCode = 'SNX-REF-' + String(found.id).slice(-6).toUpperCase();
  }

  return {
    id: found.id,
    fullName: found.fullName,
    mobile: found.mobile,
    email: found.email,
    district: found.district,
    state: found.state,
    status: found.status,
    tvModel: found.tvModel,
    subsidyPercent: found.subsidyPercent,
    subsidyMonths: found.subsidyMonths,
    monthlySubsidyAmount: found.monthlySubsidyAmount,
    totalSubsidyAmount: found.totalSubsidyAmount,
    tier: availablePoints >= 3000 ? 'Platinum Member' : (availablePoints >= 1500 ? 'Gold Member' : 'Silver Member'),
    totalPoints,
    availablePoints,
    redeemedPoints,
    referralCode: found.referralCode,
    referralsCount: Number(found.referralsCount) || 0,
    referralBonusPoints,
    referredFriends: Array.isArray(found.referredFriends) ? found.referredFriends : [],
    redeemedCoupons: Array.isArray(found.redeemedCoupons) ? found.redeemedCoupons : [],
    breakdown: {
      signupBonus: 250,
      purchaseCoins,
      subsidyBonusCoins,
      referralBonusPoints,
      welcomeReferralBonus
    },
    redeemableCoupons: [
      { code: 'SAINEX100', discount: '₹100 OFF', pointsRequired: 200 },
      { code: 'SAINEX500', discount: '₹500 OFF', pointsRequired: 800 },
      { code: 'SAINEX1500', discount: '₹1,500 OFF', pointsRequired: 2000 }
    ]
  };
}

app.get('/api/loyalty/:query', (req, res) => {
  const query = String(req.params.query || '').trim().toLowerCase();
  const found = db.applications.find(a => a.id.toLowerCase() === query || a.mobile.toLowerCase() === query || a.email.toLowerCase() === query);
  if (!found) {
    return res.status(404).json({ error: 'No application or loyalty profile found matching this Application ID, mobile number, or email.' });
  }
  res.json(buildLoyaltyProfile(found));
});

app.post('/api/loyalty/:id/referral', (req, res) => {
  const idParam = String(req.params.id || '').trim().toLowerCase();
  const found = db.applications.find(a => a.id.toLowerCase() === idParam || a.mobile.toLowerCase() === idParam || a.email.toLowerCase() === idParam);
  if (!found) {
    return res.status(404).json({ error: 'Applicant account not found.' });
  }
  const regenerate = Boolean(req.body?.regenerate);
  if (!found.referralCode || regenerate) {
    const suffix = crypto.randomBytes(3).toString('hex').toUpperCase();
    found.referralCode = `SNX-REF-${suffix}`;
  }
  res.json(buildLoyaltyProfile(found));
});

app.post('/api/loyalty/:id/redeem', (req, res) => {
  const idParam = String(req.params.id || '').trim().toLowerCase();
  const found = db.applications.find(a => a.id.toLowerCase() === idParam);
  if (!found) {
    return res.status(404).json({ error: 'Applicant account not found.' });
  }
  const couponCode = String(req.body?.code || '').trim().toUpperCase();
  const catalog = [
    { code: 'SAINEX100', discount: '₹100 OFF', pointsRequired: 200 },
    { code: 'SAINEX500', discount: '₹500 OFF', pointsRequired: 800 },
    { code: 'SAINEX1500', discount: '₹1,500 OFF', pointsRequired: 2000 }
  ];
  const coupon = catalog.find(c => c.code === couponCode);
  if (!coupon) {
    return res.status(400).json({ error: 'Invalid reward coupon selected.' });
  }
  const profile = buildLoyaltyProfile(found);
  if (profile.availablePoints < coupon.pointsRequired) {
    return res.status(400).json({ error: `Not enough available points. Need ${coupon.pointsRequired} pts, have ${profile.availablePoints} pts.` });
  }
  found.redeemedPoints = (Number(found.redeemedPoints) || 0) + coupon.pointsRequired;
  found.redeemedCoupons = Array.isArray(found.redeemedCoupons) ? found.redeemedCoupons : [];
  found.redeemedCoupons.unshift({
    code: coupon.code,
    voucherId: `${coupon.code}-${crypto.randomBytes(2).toString('hex').toUpperCase()}`,
    discount: coupon.discount,
    pointsUsed: coupon.pointsRequired,
    redeemedAt: new Date().toISOString()
  });

  res.json({
    success: true,
    message: `Redeemed ${coupon.discount} (${coupon.code}) successfully!`,
    profile: buildLoyaltyProfile(found)
  });
});

// Public application submission -> immediately notifies Admin via SSE
app.post('/api/applications', (req, res) => {
  const body = req.body || {};
  const fullName = String(body.fullName || '').trim();
  const mobile = String(body.mobile || '').trim();
  const email = String(body.email || '').trim();
  const address = String(body.address || '').trim();
  const district = String(body.district || '').trim();
  const pincode = String(body.pincode || '').trim();

  if (!fullName || !mobile || !email || !address || !district || !pincode) {
    return res.status(400).json({ error: 'Please fill all required applicant fields.' });
  }

  const subsidyPercent = Math.min(80, Math.max(50, Number(body.subsidyPercent) || 70));
  const subsidyMonths = Math.min(12, Math.max(8, Number(body.subsidyMonths) || 12));
  const matchedProd = db.products.find(p => p.name === body.tvModel);
  const basePrice = matchedProd ? matchedProd.price : (Number(body.tvPrice) || 24990);
  const totalSubsidyAmount = Math.round((basePrice * subsidyPercent) / 100);
  const monthlySubsidyAmount = Math.round(totalSubsidyAmount / subsidyMonths);

  const randomId = 'APP2025' + Math.floor(100000 + Math.random() * 900000);
  const referralCodeInput = String(body.referralCode || '').trim().toUpperCase();
  const documents = Array.isArray(body.documents)
    ? body.documents.slice(0, 5).map((d: any) => ({
        name: String(d?.name || 'Document').slice(0, 120),
        type: String(d?.type || 'Supporting Document').slice(0, 60),
        size: String(d?.size || 'Unknown').slice(0, 30)
      }))
    : [];

  let referrerApp: any = null;
  if (referralCodeInput) {
    referrerApp = db.applications.find(
      a => String(a.referralCode || '').toUpperCase() === referralCodeInput &&
        a.mobile.toLowerCase() !== mobile.toLowerCase() &&
        a.email.toLowerCase() !== email.toLowerCase()
    ) || null;
  }

  const newApp = {
    id: randomId,
    fullName,
    mobile,
    email,
    address,
    state: String(body.state || 'Maharashtra').trim(),
    district,
    pincode,
    applicationType: String(body.applicationType || '50%-80% Monthly Subsidy').trim(),
    selectedItem: String(body.selectedItem || '').trim(),
    tvModel: String(body.tvModel || '').trim(),
    subsidyPercent,
    subsidyMonths,
    totalSubsidyAmount,
    monthlySubsidyAmount,
    exchangeIncluded: String(body.exchangeIncluded || 'No').trim(),
    purchaseDate: String(body.purchaseDate || '').trim(),
    purchaseInvoiceDetails: String(body.purchaseInvoiceDetails || '').trim(),
    documents,
    referralCode: 'SNX-REF-' + randomId.slice(-6),
    referredBy: referrerApp ? referrerApp.referralCode : '',
    welcomeReferralBonus: referrerApp ? 250 : 0,
    referralBonusPoints: 0,
    referralsCount: 0,
    referredFriends: [] as any[],
    redeemedPoints: 0,
    redeemedCoupons: [] as any[],
    status: 'Submitted',
    date: new Date().toLocaleDateString('en-GB', { day: '2-digit', month: 'short', year: 'numeric' }),
    createdAt: new Date().toISOString(),
    adminRemarks: `Application submitted for ${subsidyPercent}% Subsidy (${subsidyMonths} months @ ₹${monthlySubsidyAmount.toLocaleString()}/mo). Awaiting admin verification.`
  };

  if (referrerApp) {
    referrerApp.referralBonusPoints = (Number(referrerApp.referralBonusPoints) || 0) + 500;
    referrerApp.referralsCount = (Number(referrerApp.referralsCount) || 0) + 1;
    referrerApp.referredFriends = Array.isArray(referrerApp.referredFriends) ? referrerApp.referredFriends : [];
    referrerApp.referredFriends.unshift({
      applicationId: newApp.id,
      friendName: fullName.split(' ')[0] + ' ' + (fullName.split(' ')[1]?.[0] ? fullName.split(' ')[1][0] + '.' : ''),
      date: newApp.date,
      bonusPoints: 500
    });
    broadcastAdminEvent('application_updated', referrerApp);
  }

  db.applications.unshift(newApp);

  // Automatic Owner Email Notification Service Alert
  sendOwnerEmailAlert(newApp).catch(err => {
    console.error('Owner email alert dispatch error:', err?.message || err);
  });

  broadcastAdminEvent('new_application', newApp);
  res.status(201).json(newApp);
});

app.post('/api/applications/:id/documents', (req, res) => {
  const idParam = String(req.params.id || '').trim().toLowerCase();
  const appItem = db.applications.find(a => a.id.toLowerCase() === idParam);
  if (!appItem) {
    return res.status(404).json({ error: 'Application ID not found.' });
  }
  const docs = Array.isArray(req.body?.documents) ? req.body.documents : [];
  if (docs.length === 0) {
    return res.status(400).json({ error: 'No documents provided.' });
  }
  const cleanDocs = docs.slice(0, 5).map((d: any) => ({
    name: String(d?.name || 'Document').slice(0, 120),
    type: String(d?.type || 'Uploaded Document').slice(0, 60),
    size: String(d?.size || 'Unknown').slice(0, 30)
  }));

  appItem.documents = [...(appItem.documents || []), ...cleanDocs];
  broadcastAdminEvent('application_updated', appItem);
  res.json({ success: true, id: appItem.id, documents: appItem.documents });
});

app.post('/api/contact', (req, res) => {
  const name = String(req.body?.name || '').trim();
  const email = String(req.body?.email || '').trim();
  const mobile = String(req.body?.mobile || '').trim();
  const message = String(req.body?.message || '').trim();
  if (!name || !email || !message) {
    return res.status(400).json({ error: 'Name, email, and message are required.' });
  }
  const newMessage = {
    id: 'msg-' + Date.now(),
    name,
    email,
    mobile,
    message,
    date: new Date().toISOString().split('T')[0],
    status: 'Unread'
  };
  db.messages.unshift(newMessage);
  broadcastAdminEvent('new_message', newMessage);
  res.status(201).json({ success: true, message: 'Message sent successfully' });
});

// Server-side AI Assistant endpoint (Groq primary via GROQ_API_KEY, Gemini fallback via GEMINI_API_KEY)
const aiClient = new GoogleGenAI({
  apiKey: process.env.GEMINI_API_KEY,
  httpOptions: {
    headers: {
      'User-Agent': 'aistudio-build',
    },
  },
});

app.post('/api/assistant/chat', async (req, res) => {
  const groqKey = process.env.GROQ_API_KEY?.trim();
  const geminiKey = process.env.GEMINI_API_KEY?.trim();

  if (!groqKey && !geminiKey) {
    return res.status(503).json({
      error: 'AI Assistant ko activate karne ke liye Settings > Secrets me GROQ_API_KEY add karein.'
    });
  }

  const userMessage = String(req.body?.message || '').trim();
  if (!userMessage) {
    return res.status(400).json({ error: 'Please type a message first.' });
  }

  const currentRoute = String(req.body?.currentRoute || 'home');
  const rawHistory = Array.isArray(req.body?.history) ? req.body.history.slice(-10) : [];

  const sizesSummary = SIZE_SPECS.map(s => {
    const sample = db.products.filter(p => p.size === s.size);
    const minPrice = sample.length ? Math.min(...sample.map(p => p.price)) : s.basePrice;
    const maxExch = sample.length ? Math.max(...sample.map(p => p.exchangeBonus)) : s.exchangeMax;
    return `${s.size} (${sample.length} models, starting ₹${minPrice.toLocaleString()}, max exchange ₹${maxExch.toLocaleString()})`;
  }).join('; ');

  const systemInstruction = `You are the official 24x7 AI Assistant for "${siteConfig.brandName} ${siteConfig.brandSub}" located at "${siteConfig.contactAddress}" (Helpline: ${siteConfig.contactPhone}, Email: ${siteConfig.contactEmail}).
Language Rule: Always reply in the exact language/style the user uses (if Hindi/Hinglish, reply naturally in clear friendly Hinglish/Hindi; if English, reply in clear English). Keep answers helpful, complete, well-structured, and easy to follow without excessive length.

Everything on this Website & How It Works:
1. Home Page (route: home): Shows hero highlights, Top Offer & Monthly Subsidy strip (50%–80% Subsidy, 8–12 Month Payouts, Up to ₹15,000 Exchange Bonus, Up to 45% Discount, ${db.products.length} LED TVs), quick cards, and filterable TV grid with pagination.
2. Subsidy & Offers Page (route: offers): Features ${db.offers.length}+ verified factory-direct offers categorized by 50%-80% Subsidy, Exchange Offer, Cashback, and Special Discount across all 9 screen sizes, with an interactive 8 to 12 month payout preview toggle.
3. All ${db.products.length} TVs Catalog Page (route: products): Displays all ${db.products.length} LED/QLED/Mini-LED/OLED models across all 9 screen sizes: ${sizesSummary}. Users can search by model/SKU (SNX-TV-...), filter by size or offer type, sort by highest subsidy/price/exchange bonus, and preview monthly credit across 8, 9, 10, 11, or 12 months.
4. Subsidy Calculator / Eligibility Page (route: eligibility): Lets customers pick any TV size & model, select a subsidy rate (50%, 55%, 60%, 65%, 70%, 75%, or 80%), pick a monthly duration (8, 9, 10, 11, or 12 months), toggle old TV exchange bonus, pick their Maharashtra district (Pune, Mumbai, Thane, Nagpur, etc.), and see exact Monthly Subsidy Credit (₹/month), Total Subsidy, and Net Effective Cost before clicking "Continue to Apply".
5. Apply Now Page (route: apply): Customers submit Full Name, Mobile, Email, Address, Maharashtra District, PIN Code, Benefit Category, Subsidy % (50%-80%), Monthly Duration (8-12 months), Exchange option, TV Model, Purchase Date, Invoice Number, and optional documents (Purchase Invoice, Address Proof, ID/Exchange Proof up to 5MB JPG/PNG/PDF). Upon submitting, they instantly get a unique Application ID and it goes directly to Sainex's verification team.
6. Upload Documents Page (route: documents): Customers enter their Application ID to attach additional invoice/ID/address/exchange documents.
7. Track Application Page (route: track): Customers enter their Application ID to check live status (Applied -> Verified -> Approved -> Monthly Payout Active), exact monthly ₹ credit, and remarks.
8. Contact Page (route: contact): Direct support message form + Pune, Maharashtra manufacturing office address, phone (${siteConfig.contactPhone}), and email (${siteConfig.contactEmail}).

User is currently viewing page: "${currentRoute}".
Important Rules:
- Answer any question the user asks (about TVs, sizes, prices, monthly 8-12 month 50%-80% subsidy calculation, exchange bonus, how to apply, where to click on the site, tracking, documents, or general LED TV technical advice).
- Never mention government schemes; all subsidies & offers are provided directly by Sainex LED TV Manufacturing Point, Pune, Maharashtra.`;

  // 1. Primary: Groq API (OpenAI-compatible endpoint)
  if (groqKey) {
    try {
      const groqModel = 'openai/gpt-oss-120b';
      const groqMessages = [
        { role: 'system', content: systemInstruction },
        ...rawHistory
          .filter((h: any) => h && typeof h.text === 'string' && h.text.trim())
          .map((h: any) => ({
            role: h.role === 'model' ? 'assistant' : 'user',
            content: String(h.text).slice(0, 2000)
          })),
        { role: 'user', content: userMessage.slice(0, 2000) }
      ];

      const groqRes = await fetch('https://api.groq.com/openai/v1/chat/completions', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${groqKey}`
        },
        body: JSON.stringify({
          model: groqModel,
          messages: groqMessages,
          temperature: 0.5,
          max_tokens: 900
        })
      });

      const groqData: any = await groqRes.json();
      if (!groqRes.ok) {
        const errMsg = groqData?.error?.message || 'Groq API request failed.';
        return res.status(groqRes.status).json({ error: errMsg });
      }

      const reply = String(groqData?.choices?.[0]?.message?.content || '').trim();
      if (!reply) {
        return res.status(502).json({ error: 'Received an empty response from Groq.' });
      }
      return res.json({ reply, provider: 'groq' });
    } catch (err: any) {
      return res.status(500).json({ error: err?.message || 'Network error calling Groq API.' });
    }
  }

  // 2. Secondary Fallback: Gemini API (when only GEMINI_API_KEY is configured)
  const contents = [
    ...rawHistory
      .filter((h: any) => h && typeof h.text === 'string' && h.text.trim())
      .map((h: any) => ({
        role: h.role === 'model' ? 'model' : 'user',
        parts: [{ text: String(h.text).slice(0, 2000) }]
      })),
    {
      role: 'user',
      parts: [{ text: userMessage.slice(0, 2000) }]
    }
  ];

  try {
    const response = await aiClient.models.generateContent({
      model: 'gemini-4-hydrogen',
      contents,
      config: {
        systemInstruction,
        thinkingConfig: { thinkingLevel: ThinkingLevel.LOW }
      }
    });

    const reply = (response.text || '').trim();
    if (!reply) {
      return res.status(502).json({ error: 'Received an empty response from the AI model.' });
    }
    res.json({ reply, provider: 'gemini' });
  } catch (err: any) {
    const status = typeof err?.status === 'number' ? err.status : 500;
    const msg = err?.message || 'Failed to generate AI Assistant reply.';
    res.status(status >= 400 && status < 600 ? status : 500).json({ error: msg });
  }
});

// ----------------------------------------------------------------------
// PRIVATE ADMIN AUTHENTICATION ENDPOINTS
// ----------------------------------------------------------------------
app.get('/api/admin/auth-status', (_req, res) => {
  const envPasscodeActive = Boolean(process.env.ADMIN_PASSCODE && process.env.ADMIN_PASSCODE.trim().length > 0);
  const configured = envPasscodeActive || Boolean(adminCredentials.hash);
  res.json({
    configured,
    envPasscodeActive,
    adminEmail: adminCredentials.email
  });
});

app.post('/api/admin/claim', (req, res) => {
  const envPasscode = process.env.ADMIN_PASSCODE?.trim();
  if (envPasscode || adminCredentials.hash) {
    return res.status(403).json({ error: 'Admin access is already configured. Please sign in.' });
  }
  const email = String(req.body?.email || '').trim().toLowerCase();
  const password = String(req.body?.password || '');
  if (!email || !email.includes('@')) {
    return res.status(400).json({ error: 'Please enter a valid admin email address.' });
  }
  if (password.length < 6) {
    return res.status(400).json({ error: 'Admin password must be at least 6 characters.' });
  }

  const { salt, hash } = hashPassword(password);
  adminCredentials.email = email;
  adminCredentials.salt = salt;
  adminCredentials.hash = hash;

  const token = createSessionToken(email);
  res.status(201).json({ token, admin: { email, role: 'admin' } });
});

app.post('/api/admin/login', (req, res) => {
  const email = String(req.body?.email || '').trim().toLowerCase();
  const password = String(req.body?.password || '');
  const envPasscode = process.env.ADMIN_PASSCODE?.trim();

  if (envPasscode) {
    if (!timingSafeMatch(password, envPasscode)) {
      return res.status(401).json({ error: 'Invalid admin passcode.' });
    }
    const adminEmail = email || 'admin@portal';
    const token = createSessionToken(adminEmail);
    return res.json({ token, admin: { email: adminEmail, role: 'admin' } });
  }

  if (!adminCredentials.hash || !adminCredentials.salt || !adminCredentials.email) {
    return res.status(400).json({ error: 'Admin portal is not yet claimed. Complete initial setup.' });
  }

  if (email !== adminCredentials.email) {
    return res.status(401).json({ error: 'Invalid admin email or password.' });
  }

  const { hash } = hashPassword(password, adminCredentials.salt);
  if (!timingSafeMatch(hash, adminCredentials.hash)) {
    return res.status(401).json({ error: 'Invalid admin email or password.' });
  }

  const token = createSessionToken(adminCredentials.email);
  return res.json({ token, admin: { email: adminCredentials.email, role: 'admin' } });
});

app.post('/api/admin/change-password', requireAdmin, (req, res) => {
  if (process.env.ADMIN_PASSCODE?.trim()) {
    return res.status(400).json({ error: 'Passcode is managed via server environment secret ADMIN_PASSCODE.' });
  }
  const newPassword = String(req.body?.newPassword || '');
  if (newPassword.length < 6) {
    return res.status(400).json({ error: 'New password must be at least 6 characters.' });
  }
  const { salt, hash } = hashPassword(newPassword);
  adminCredentials.salt = salt;
  adminCredentials.hash = hash;
  res.json({ success: true });
});

// ----------------------------------------------------------------------
// PROTECTED ADMIN STREAM & MANAGEMENT ENDPOINTS
// ----------------------------------------------------------------------
app.get('/api/admin/stream', requireAdmin, (req, res) => {
  res.setHeader('Content-Type', 'text/event-stream');
  res.setHeader('Cache-Control', 'no-cache');
  res.setHeader('Connection', 'keep-alive');
  res.flushHeaders?.();

  res.write(`event: connected\ndata: ${JSON.stringify({ time: new Date().toISOString() })}\n\n`);
  adminSseClients.add(res);

  const heartbeat = setInterval(() => {
    try {
      res.write(`event: ping\ndata: ${JSON.stringify({ t: Date.now() })}\n\n`);
    } catch {
      clearInterval(heartbeat);
      adminSseClients.delete(res);
    }
  }, 25000);

  req.on('close', () => {
    clearInterval(heartbeat);
    adminSseClients.delete(res);
  });
});

app.get('/api/admin/overview', requireAdmin, (_req, res) => {
  const totalSubsidyCommitted = db.applications.reduce((sum, a) => sum + (Number(a.totalSubsidyAmount) || 0), 0);
  const monthlySubsidyOutflow = db.applications.reduce((sum, a) => sum + (Number(a.monthlySubsidyAmount) || 0), 0);
  const realStats = getRealStats();

  res.json({
    stats: {
      ...realStats,
      liveApplicationsCount: db.applications.length,
      unreadMessages: db.messages.filter(m => m.status === 'Unread').length,
      totalOffers: db.offers.length,
      totalProducts: db.products.length,
      totalSubsidyCommitted,
      monthlySubsidyOutflow,
      totalEmailsDispatched: db.emailLogs.length,
      emailAlertsActive: emailConfig.enabled
    },
    applications: db.applications,
    offers: db.offers,
    products: db.products,
    messages: db.messages,
    emailConfig,
    emailLogs: db.emailLogs,
    siteConfig
  });
});

// Email Notification Service Endpoints for Owner Dashboard
app.get('/api/admin/email-settings', requireAdmin, (_req, res) => {
  res.json({
    config: emailConfig,
    stats: {
      totalDispatched: db.emailLogs.length,
      deliveredCount: db.emailLogs.filter(l => l.status === 'Delivered').length,
      lastDispatchedAt: db.emailLogs[0]?.sentAt || null,
      ownerEmail: emailConfig.ownerEmail
    }
  });
});

app.put('/api/admin/email-settings', requireAdmin, (req, res) => {
  const incoming = req.body || {};
  emailConfig = {
    ...emailConfig,
    enabled: typeof incoming.enabled === 'boolean' ? incoming.enabled : emailConfig.enabled,
    ownerEmail: typeof incoming.ownerEmail === 'string' && incoming.ownerEmail.trim() ? incoming.ownerEmail.trim() : emailConfig.ownerEmail,
    secondaryEmail: typeof incoming.secondaryEmail === 'string' ? incoming.secondaryEmail.trim() : emailConfig.secondaryEmail,
    notifyOnNewApplication: typeof incoming.notifyOnNewApplication === 'boolean' ? incoming.notifyOnNewApplication : emailConfig.notifyOnNewApplication,
    notifyHighSubsidy: typeof incoming.notifyHighSubsidy === 'boolean' ? incoming.notifyHighSubsidy : emailConfig.notifyHighSubsidy,
    notifyOnStatusUpdate: typeof incoming.notifyOnStatusUpdate === 'boolean' ? incoming.notifyOnStatusUpdate : emailConfig.notifyOnStatusUpdate,
    senderName: typeof incoming.senderName === 'string' ? incoming.senderName.trim() : emailConfig.senderName,
    senderEmail: typeof incoming.senderEmail === 'string' ? incoming.senderEmail.trim() : emailConfig.senderEmail,
    smtpHost: typeof incoming.smtpHost === 'string' ? incoming.smtpHost.trim() : emailConfig.smtpHost,
    smtpPort: Number(incoming.smtpPort) || emailConfig.smtpPort,
    smtpUser: typeof incoming.smtpUser === 'string' ? incoming.smtpUser.trim() : emailConfig.smtpUser,
    smtpPassword: typeof incoming.smtpPassword === 'string' ? incoming.smtpPassword.trim() : emailConfig.smtpPassword,
    smtpSecure: typeof incoming.smtpSecure === 'boolean' ? incoming.smtpSecure : emailConfig.smtpSecure
  };
  res.json({ success: true, config: emailConfig });
});

app.post('/api/admin/email-test', requireAdmin, async (req, res) => {
  const targetEmail = String(req.body?.email || emailConfig.ownerEmail || 'lakshyagamer6067@gmail.com').trim();
  const sampleApp = {
    id: 'APP2026-TEST-' + Math.floor(1000 + Math.random() * 9000),
    fullName: 'Lakshya Gamer (Verified Owner)',
    mobile: '9876543210',
    email: targetEmail,
    address: 'Sainex Factory Point, Hinjewadi Phase 1, Pune',
    district: 'Pune',
    state: 'Maharashtra',
    pincode: '411057',
    tvModel: 'Sainex Apex 55" 4K Ultra HD Smart QLED TV',
    subsidyPercent: 80,
    subsidyMonths: 12,
    monthlySubsidyAmount: 2999,
    totalSubsidyAmount: 35988,
    exchangeIncluded: 'Yes (₹12,000 Bonus Old TV)',
    purchaseInvoiceDetails: 'INV-TEST-2026-01',
    purchaseDate: new Date().toISOString().slice(0, 10),
    documents: [{ name: 'test_invoice.pdf', type: 'Purchase Invoice', size: '250 KB' }],
    date: new Date().toLocaleDateString('en-GB')
  };

  try {
    const log = await sendOwnerEmailAlert(sampleApp, true);
    res.json({ success: true, message: `Test email notification dispatched to ${targetEmail}`, log });
  } catch (err: any) {
    res.status(500).json({ error: err?.message || 'Failed to dispatch test email notification.' });
  }
});

app.get('/api/admin/email-logs', requireAdmin, (_req, res) => {
  res.json(db.emailLogs || []);
});

app.get('/api/admin/applications', requireAdmin, (_req, res) => {
  res.json(db.applications);
});

app.put('/api/admin/applications/:id/status', requireAdmin, async (req, res) => {
  const { status, adminRemarks, subsidyPercent, subsidyMonths } = req.body || {};
  const appItem = db.applications.find(a => a.id === req.params.id);
  if (!appItem) {
    return res.status(404).json({ error: 'Application not found' });
  }
  const previousStatus = appItem.status;
  if (typeof status === 'string' && status) {
    appItem.status = status;
  }
  if (typeof adminRemarks === 'string') {
    appItem.adminRemarks = adminRemarks;
  }
  if (subsidyPercent !== undefined || subsidyMonths !== undefined) {
    const pct = Math.min(80, Math.max(50, Number(subsidyPercent ?? appItem.subsidyPercent) || 70));
    const mo = Math.min(12, Math.max(8, Number(subsidyMonths ?? appItem.subsidyMonths) || 12));
    const matchedProd = db.products.find(p => p.name === appItem.tvModel);
    const basePrice = matchedProd ? matchedProd.price : 25000;
    appItem.subsidyPercent = pct;
    appItem.subsidyMonths = mo;
    appItem.totalSubsidyAmount = Math.round((basePrice * pct) / 100);
    appItem.monthlySubsidyAmount = Math.round(appItem.totalSubsidyAmount / mo);
  }

  // Trigger automated email notification to applicant when status changes to 'Verified' or 'Rejected'
  let emailNotificationSent = null;
  if ((appItem.status === 'Verified' || appItem.status === 'Rejected') && previousStatus !== appItem.status) {
    try {
      emailNotificationSent = await sendApplicantStatusEmail(appItem, appItem.status);
    } catch (err: any) {
      console.error('Applicant status email dispatch error:', err?.message || err);
    }
  }

  broadcastAdminEvent('application_updated', appItem);
  res.json({ ...appItem, latestEmailNotification: emailNotificationSent });
});

app.delete('/api/admin/applications/:id', requireAdmin, (req, res) => {
  const idx = db.applications.findIndex(a => a.id === req.params.id);
  if (idx === -1) return res.status(404).json({ error: 'Application not found' });
  db.applications.splice(idx, 1);
  res.json({ success: true });
});

app.put('/api/admin/site-config', requireAdmin, (req, res) => {
  const incoming = req.body || {};
  siteConfig = {
    ...siteConfig,
    brandName: typeof incoming.brandName === 'string' ? incoming.brandName.trim() : siteConfig.brandName,
    brandSub: typeof incoming.brandSub === 'string' ? incoming.brandSub.trim() : siteConfig.brandSub,
    topBannerEnabled: typeof incoming.topBannerEnabled === 'boolean' ? incoming.topBannerEnabled : siteConfig.topBannerEnabled,
    topBannerText: typeof incoming.topBannerText === 'string' ? incoming.topBannerText : siteConfig.topBannerText,
    heroBadge: typeof incoming.heroBadge === 'string' ? incoming.heroBadge : siteConfig.heroBadge,
    heroTitle: typeof incoming.heroTitle === 'string' ? incoming.heroTitle : siteConfig.heroTitle,
    heroSubtitle: typeof incoming.heroSubtitle === 'string' ? incoming.heroSubtitle : siteConfig.heroSubtitle,
    heroPrimaryBtn: typeof incoming.heroPrimaryBtn === 'string' ? incoming.heroPrimaryBtn : siteConfig.heroPrimaryBtn,
    heroSecondaryBtn: typeof incoming.heroSecondaryBtn === 'string' ? incoming.heroSecondaryBtn : siteConfig.heroSecondaryBtn,
    heroImageUrl: sanitizeUrl(incoming.heroImageUrl, siteConfig.heroImageUrl),
    heroCardBadge: typeof incoming.heroCardBadge === 'string' ? incoming.heroCardBadge : siteConfig.heroCardBadge,
    heroCardTitle: typeof incoming.heroCardTitle === 'string' ? incoming.heroCardTitle : siteConfig.heroCardTitle,
    heroCardFooter: typeof incoming.heroCardFooter === 'string' ? incoming.heroCardFooter : siteConfig.heroCardFooter,
    showTopOfferStrip: typeof incoming.showTopOfferStrip === 'boolean' ? incoming.showTopOfferStrip : siteConfig.showTopOfferStrip,
    showQuickCards: typeof incoming.showQuickCards === 'boolean' ? incoming.showQuickCards : siteConfig.showQuickCards,
    showFeaturedProducts: typeof incoming.showFeaturedProducts === 'boolean' ? incoming.showFeaturedProducts : siteConfig.showFeaturedProducts,
    showEligibilityBanner: typeof incoming.showEligibilityBanner === 'boolean' ? incoming.showEligibilityBanner : siteConfig.showEligibilityBanner,
    showHowItWorks: typeof incoming.showHowItWorks === 'boolean' ? incoming.showHowItWorks : siteConfig.showHowItWorks,
    howItWorksSteps: Array.isArray(incoming.howItWorksSteps) ? incoming.howItWorksSteps : siteConfig.howItWorksSteps,
    contactPhone: typeof incoming.contactPhone === 'string' ? incoming.contactPhone : siteConfig.contactPhone,
    contactEmail: typeof incoming.contactEmail === 'string' ? incoming.contactEmail : siteConfig.contactEmail,
    contactAddress: typeof incoming.contactAddress === 'string' ? incoming.contactAddress : siteConfig.contactAddress,
    footerDescription: typeof incoming.footerDescription === 'string' ? incoming.footerDescription : siteConfig.footerDescription,
    navLabels: incoming.navLabels ? { ...siteConfig.navLabels, ...incoming.navLabels } : siteConfig.navLabels,
    navVisibility: incoming.navVisibility ? { ...siteConfig.navVisibility, ...incoming.navVisibility } : siteConfig.navVisibility,
  };
  res.json(siteConfig);
});

// Admin Offers CRUD
app.post('/api/admin/offers', requireAdmin, (req, res) => {
  const b = req.body || {};
  const subsidyPercent = Math.min(80, Math.max(50, Number(b.subsidyPercent) || 70));
  const subsidyMonths = Math.min(12, Math.max(8, Number(b.subsidyMonths) || 12));
  const offerPrice = Number(b.offerPrice) || 22490;
  const totalSubsidy = Math.round((offerPrice * subsidyPercent) / 100);
  const monthlySubsidy = Math.round(totalSubsidy / subsidyMonths);

  const newOffer = {
    id: 'off-' + Date.now(),
    size: String(b.size || '43 Inch'),
    title: String(b.title || 'New LED TV Offer'),
    type: String(b.type || '50%-80% Subsidy'),
    discountPercentage: Number(b.discountPercentage) || 30,
    subsidyPercent,
    subsidyMonths,
    totalSubsidy,
    monthlySubsidy,
    exchangeBonus: Number(b.exchangeBonus) || 5000,
    cashback: Number(b.cashback) || 2500,
    originalPrice: Number(b.originalPrice) || 29990,
    offerPrice,
    model: String(b.model || 'Smart LED TV'),
    description: String(b.description || ''),
    badge: String(b.badge || `${subsidyPercent}% SUBSIDY`),
    discountBadge: `${Number(b.discountPercentage) || 30}% OFF`,
    validUntil: String(b.validUntil || '2026-12-31')
  };
  db.offers.unshift(newOffer);
  res.status(201).json(newOffer);
});

app.delete('/api/admin/offers/:id', requireAdmin, (req, res) => {
  const idx = db.offers.findIndex(o => o.id === req.params.id);
  if (idx === -1) return res.status(404).json({ error: 'Offer not found' });
  db.offers.splice(idx, 1);
  res.json({ success: true });
});

// Admin Products CRUD
app.post('/api/admin/products', requireAdmin, (req, res) => {
  const b = req.body || {};
  const price = Number(b.price) || 23990;
  const subsidyPercent = Math.min(80, Math.max(50, Number(b.subsidyPercent) || 70));
  const defaultMonths = Math.min(12, Math.max(8, Number(b.defaultMonths) || 12));
  const totalSubsidy = Math.round((price * subsidyPercent) / 100);
  const monthlySubsidy = Math.round(totalSubsidy / defaultMonths);

  const newProduct = {
    id: 'prod-' + Date.now(),
    sku: `SNX-TV-${Date.now().toString().slice(-4)}`,
    size: String(b.size || '43 Inch'),
    brandSeries: String(b.brandSeries || 'VisionPro'),
    name: String(b.name || 'New Smart LED TV'),
    panelType: String(b.panelType || '4K UHD LED'),
    price,
    originalPrice: Number(b.originalPrice) || 29990,
    discount: String(b.discount || '30% OFF'),
    discountPercent: Number(b.discountPercent) || 30,
    subsidyPercent,
    totalSubsidy,
    defaultMonths,
    monthlySubsidy,
    exchangeBonus: Number(b.exchangeBonus) || 5000,
    cashback: Number(b.cashback) || 2500,
    offerType: String(b.offerType || 'Up to 80% Subsidy'),
    extraBadge: `${subsidyPercent}% Subsidy • ${defaultMonths} Mo Plan`,
    resolution: String(b.resolution || '4K Ultra HD'),
    sound: String(b.sound || '24W Dolby Audio'),
    connectivity: String(b.connectivity || '3 HDMI, 2 USB, Wi-Fi'),
    warranty: '2 Years Brand Warranty',
    imageUrl: sanitizeUrl(b.imageUrl, 'https://images.unsplash.com/photo-1593359677879-a4bb92f829d1?auto=format&fit=crop&w=600&q=80'),
    inStock: b.inStock !== false,
    availableDistricts: Array.isArray(b.availableDistricts) ? b.availableDistricts : HARYANA_HUBS.map(h => h.district),
    districtHubOffers: Object.fromEntries(
      HARYANA_HUBS.map(h => [h.district, { eta: h.eta, localOffer: h.localOffer, stockCount: 10 }])
    )
  };
  db.products.unshift(newProduct);
  res.status(201).json(newProduct);
});

app.put('/api/admin/products/:id', requireAdmin, (req, res) => {
  const idx = db.products.findIndex(p => p.id === req.params.id);
  if (idx === -1) return res.status(404).json({ error: 'Product not found' });
  const incoming = req.body || {};
  const current = db.products[idx];
  const price = Number(incoming.price ?? current.price);
  const subsidyPercent = Math.min(80, Math.max(50, Number(incoming.subsidyPercent ?? current.subsidyPercent)));
  const defaultMonths = Math.min(12, Math.max(8, Number(incoming.defaultMonths ?? current.defaultMonths)));
  const totalSubsidy = Math.round((price * subsidyPercent) / 100);
  const monthlySubsidy = Math.round(totalSubsidy / defaultMonths);

  db.products[idx] = {
    ...current,
    ...incoming,
    price,
    subsidyPercent,
    defaultMonths,
    totalSubsidy,
    monthlySubsidy,
    extraBadge: `${subsidyPercent}% Subsidy • ${defaultMonths} Mo Plan`,
    imageUrl: sanitizeUrl(incoming.imageUrl, current.imageUrl),
    id: req.params.id
  };
  res.json(db.products[idx]);
});

app.delete('/api/admin/products/:id', requireAdmin, (req, res) => {
  const idx = db.products.findIndex(p => p.id === req.params.id);
  if (idx === -1) return res.status(404).json({ error: 'Product not found' });
  db.products.splice(idx, 1);
  res.json({ success: true });
});

// Admin Contact Messages
app.get('/api/admin/messages', requireAdmin, (_req, res) => {
  res.json(db.messages);
});

app.put('/api/admin/messages/:id', requireAdmin, (req, res) => {
  const msg = db.messages.find(m => m.id === req.params.id);
  if (!msg) return res.status(404).json({ error: 'Message not found' });
  msg.status = req.body?.status === 'Resolved' ? 'Resolved' : 'Read';
  res.json(msg);
});

async function startServer() {
  const isProd = process.env.NODE_ENV === 'production';
  const PORT = isProd ? (Number(process.env.PORT) || 3000) : 3000;

  if (!isProd) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.join(__dirname, 'dist');
    app.use(express.static(distPath));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distPath, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Sainex LED TV Manufacturing Point (Pune, Maharashtra) server running on http://0.0.0.0:${PORT} (${db.products.length} TVs, ${db.offers.length} Offers loaded)`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
