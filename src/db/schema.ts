import {
  integer,
  pgTable,
  varchar,
  text,
  timestamp,
  pgEnum,
  real,
} from 'drizzle-orm/pg-core';

export const severityEnum = pgEnum('severity', ['low', 'medium', 'high', 'critical']);
export const malwareTypeEnum = pgEnum('malware_type', [
  'ransomware',
  'trojan',
  'worm',
  'spyware',
  'adware',
  'rootkit',
  'botnet',
  'keylogger',
  'exploit',
  'backdoor',
  'other',
]);

export const malwareSamples = pgTable('malware_samples', {
  id: integer().primaryKey().generatedAlwaysAsIdentity(),
  name: varchar({ length: 255 }).notNull(),
  type: malwareTypeEnum().notNull(),
  sha256Hash: varchar('sha256_hash', { length: 64 }),
  originCountry: varchar('origin_country', { length: 100 }),
  targetCountries: text('target_countries'), // JSON array stored as text
  firstSeen: timestamp('first_seen').defaultNow(),
  lastSeen: timestamp('last_seen').defaultNow(),
  severity: severityEnum().notNull().default('medium'),
  description: text(),
  tags: text(), // JSON array stored as text
  source: varchar({ length: 255 }),
});

export const ransomwareGroups = pgTable('ransomware_groups', {
  id: integer().primaryKey().generatedAlwaysAsIdentity(),
  name: varchar({ length: 255 }).notNull().unique(),
  aliases: text(), // JSON array stored as text
  activeFrom: timestamp('active_from'),
  activeTo: timestamp('active_to'),
  originCountry: varchar('origin_country', { length: 100 }),
  targetSectors: text('target_sectors'), // JSON array stored as text
  totalVictims: integer('total_victims').default(0),
  description: text(),
  encryptionMethod: varchar('encryption_method', { length: 100 }),
  ransomCurrencyDemanded: varchar('ransom_currency', { length: 50 }),
  avgRansomUsd: real('avg_ransom_usd'),
});

export const attackEvents = pgTable('attack_events', {
  id: integer().primaryKey().generatedAlwaysAsIdentity(),
  malwareName: varchar('malware_name', { length: 255 }).notNull(),
  malwareType: malwareTypeEnum('malware_type').notNull(),
  targetCountry: varchar('target_country', { length: 100 }).notNull(),
  targetSector: varchar('target_sector', { length: 100 }),
  attackDate: timestamp('attack_date').defaultNow(),
  reportedAt: timestamp('reported_at').defaultNow(),
  severity: severityEnum().notNull().default('medium'),
  source: varchar({ length: 255 }),
  notes: text(),
});
