CREATE TYPE "public"."malware_type" AS ENUM('ransomware', 'trojan', 'worm', 'spyware', 'adware', 'rootkit', 'botnet', 'keylogger', 'exploit', 'backdoor', 'other');--> statement-breakpoint
CREATE TYPE "public"."severity" AS ENUM('low', 'medium', 'high', 'critical');--> statement-breakpoint
CREATE TABLE "attack_events" (
	"id" integer PRIMARY KEY GENERATED ALWAYS AS IDENTITY (sequence name "attack_events_id_seq" INCREMENT BY 1 MINVALUE 1 MAXVALUE 2147483647 START WITH 1 CACHE 1),
	"malware_name" varchar(255) NOT NULL,
	"malware_type" "malware_type" NOT NULL,
	"target_country" varchar(100) NOT NULL,
	"target_sector" varchar(100),
	"attack_date" timestamp DEFAULT now(),
	"reported_at" timestamp DEFAULT now(),
	"severity" "severity" DEFAULT 'medium' NOT NULL,
	"source" varchar(255),
	"notes" text
);
--> statement-breakpoint
CREATE TABLE "malware_samples" (
	"id" integer PRIMARY KEY GENERATED ALWAYS AS IDENTITY (sequence name "malware_samples_id_seq" INCREMENT BY 1 MINVALUE 1 MAXVALUE 2147483647 START WITH 1 CACHE 1),
	"name" varchar(255) NOT NULL,
	"type" "malware_type" NOT NULL,
	"sha256_hash" varchar(64),
	"origin_country" varchar(100),
	"target_countries" text,
	"first_seen" timestamp DEFAULT now(),
	"last_seen" timestamp DEFAULT now(),
	"severity" "severity" DEFAULT 'medium' NOT NULL,
	"description" text,
	"tags" text,
	"source" varchar(255)
);
--> statement-breakpoint
CREATE TABLE "ransomware_groups" (
	"id" integer PRIMARY KEY GENERATED ALWAYS AS IDENTITY (sequence name "ransomware_groups_id_seq" INCREMENT BY 1 MINVALUE 1 MAXVALUE 2147483647 START WITH 1 CACHE 1),
	"name" varchar(255) NOT NULL,
	"aliases" text,
	"active_from" timestamp,
	"active_to" timestamp,
	"origin_country" varchar(100),
	"target_sectors" text,
	"total_victims" integer DEFAULT 0,
	"description" text,
	"encryption_method" varchar(100),
	"ransom_currency" varchar(50),
	"avg_ransom_usd" real,
	CONSTRAINT "ransomware_groups_name_unique" UNIQUE("name")
);
