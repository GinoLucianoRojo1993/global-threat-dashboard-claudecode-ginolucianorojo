# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Commands

```bash
npm run dev      # Start dev server (http://localhost:3000)
npm run build    # Production build
npm run start    # Start production server
npm run lint     # Run ESLint
```

## Architecture

This is a **Next.js 16 App Router** project using React 19, TypeScript, and Tailwind CSS v4.

- **`proxy.ts`** — Next.js 16 proxy (replaces `middleware.ts`). Runs Clerk's `clerkMiddleware()` on every request to enforce auth. Next.js 16 renamed the middleware file convention from `middleware.ts` to `proxy.ts`.
- **`app/`** — App Router directory. Each folder becomes a route segment. `layout.tsx` wraps child pages; `page.tsx` is the route UI.
- **`app/layout.tsx`** — Root layout: sets global fonts (Geist Sans/Mono via `next/font/google`) and imports `globals.css`.
- **`app/globals.css`** — Global styles; Tailwind is imported here via `@import "tailwindcss"`.
- **`public/`** — Static assets served at `/`.
- **`@/*`** path alias maps to the project root (e.g. `@/app/...`, `@/components/...`).

### Key conventions

- **Routing**: file-based via App Router. Add `app/<route>/page.tsx` to create a new page.
- **Server vs Client components**: components are Server Components by default. Add `"use client"` at the top of a file to opt into client-side rendering.
- **Styling**: utility-first with Tailwind CSS v4. No separate `tailwind.config` — configuration lives in CSS via `@theme` if customization is needed.
- **TypeScript**: strict mode enabled. Path alias `@/*` resolves from project root.
