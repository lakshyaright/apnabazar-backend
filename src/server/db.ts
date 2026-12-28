import fs from 'fs';
import path from 'path';
import { buildSeedDatabase } from './seed.ts';
import type { MarketplaceDatabase } from './types.ts';

const DATA_DIR = path.resolve(process.cwd(), 'data');
const DB_FILE = path.join(DATA_DIR, 'marketplace.json');

let memoryDb: MarketplaceDatabase | null = null;
let txQueue: Promise<unknown> = Promise.resolve();

function ensureDir(): void {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
}

function writeAtomic(db: MarketplaceDatabase): void {
  ensureDir();
  const tmpFile = `${DB_FILE}.tmp`;
  fs.writeFileSync(tmpFile, JSON.stringify(db, null, 2), 'utf8');
  fs.renameSync(tmpFile, DB_FILE);
}

export function loadDatabase(): MarketplaceDatabase {
  if (memoryDb) return memoryDb;
  ensureDir();
  if (fs.existsSync(DB_FILE)) {
    try {
      const raw = fs.readFileSync(DB_FILE, 'utf8');
      const parsed = JSON.parse(raw) as MarketplaceDatabase;
      if (parsed && Array.isArray(parsed.users) && Array.isArray(parsed.shops) && parsed.settings) {
        if (parsed.settings.platformName === 'Local Market Online') {
          parsed.settings.platformName = 'ApnaBazaar';
          parsed.settings.supportEmail = 'support@apnabazaar.in';
          writeAtomic(parsed);
        }
        memoryDb = parsed;
        return memoryDb;
      }
    } catch (error) {
      console.error('Failed to read existing store, re-seeding:', error);
    }
  }
  const seeded = buildSeedDatabase();
  writeAtomic(seeded);
  memoryDb = seeded;
  return memoryDb;
}

export function getDb(): MarketplaceDatabase {
  return loadDatabase();
}

/**
 * Serialized ACID-style transaction wrapper with automatic snapshot rollback on error.
 */
export async function withTransaction<T>(fn: (db: MarketplaceDatabase) => T | Promise<T>): Promise<T> {
  const run = async (): Promise<T> => {
    const current = loadDatabase();
    const snapshot = structuredClone(current);
    try {
      const result = await fn(current);
      writeAtomic(current);
      return result;
    } catch (error) {
      memoryDb = snapshot;
      throw error;
    }
  };
  const next = txQueue.then(run, run);
  txQueue = next.catch(() => undefined);
  return next;
}

export function genId(prefix: string): string {
  return `${prefix}-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 7)}`;
}

export function genOtp4(): string {
  return String(Math.floor(1000 + Math.random() * 9000));
}

export function roundMoney(n: number): number {
  return Math.round((n + Number.EPSILON) * 100) / 100;
}
