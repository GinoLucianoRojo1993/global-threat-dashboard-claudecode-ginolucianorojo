import type { Metadata } from "next";
import { Geist, Geist_Mono } from "next/font/google";
import "./globals.css";

const geistSans = Geist({
  variable: "--font-geist-sans",
  subsets: ["latin"],
});

const geistMono = Geist_Mono({
  variable: "--font-geist-mono",
  subsets: ["latin"],
});

export const metadata: Metadata = {
  title: "Global Threat Intelligence Dashboard",
  description: "Live malware, APT group, and ransomware intelligence dashboard by Gino Luciano Rojo.",
};

const clerkKey = process.env.NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY;

// Dynamically import Clerk components only when keys are present.
// This allows the build to succeed in environments where Clerk is not yet configured.
async function AuthHeader() {
  if (!clerkKey) return null;

  const { SignInButton, SignUpButton, SignedIn, SignedOut, UserButton } =
    await import("@clerk/nextjs");

  return (
    <header className="fixed top-2 right-4 z-50 flex gap-2 items-center">
      <SignedOut>
        <SignInButton />
        <SignUpButton />
      </SignedOut>
      <SignedIn>
        <UserButton />
      </SignedIn>
    </header>
  );
}

export default async function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  if (clerkKey) {
    const { ClerkProvider } = await import("@clerk/nextjs");
    return (
      <ClerkProvider>
        <html lang="en">
          <body className={`${geistSans.variable} ${geistMono.variable} antialiased`}>
            <AuthHeader />
            {children}
          </body>
        </html>
      </ClerkProvider>
    );
  }

  // No Clerk keys — render without auth wrapper (build / preview without Clerk)
  return (
    <html lang="en">
      <body className={`${geistSans.variable} ${geistMono.variable} antialiased`}>
        {children}
      </body>
    </html>
  );
}
