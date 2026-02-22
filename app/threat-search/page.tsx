import type { Metadata } from "next";
import ThreatBrowser from "./ThreatBrowser";

export const metadata: Metadata = {
  title: "Threat Browser — Global APT & Malware Intelligence",
  description:
    "Search live malware samples, APT groups, and indicators of compromise from MalwareBazaar and ThreatFox.",
};

export default function ThreatSearchPage() {
  return <ThreatBrowser />;
}
