export interface AptGroup {
  name: string;
  aliases: string[];
  origin: string;
  originCountry: string;
  sponsor: string;
  activeSince: string;
  targetRegions: string[];
  targetSectors: string[];
  tools: string[];
  description: string;
  severity: "critical" | "high" | "medium";
  flag: string;
}

export const APT_GROUPS: AptGroup[] = [
  {
    name: "APT28",
    aliases: ["Fancy Bear", "Sofacy", "STRONTIUM", "Sednit"],
    origin: "Russia",
    originCountry: "RU",
    sponsor: "GRU Unit 26165",
    activeSince: "2008",
    targetRegions: ["Europe", "USA", "NATO", "Eastern Europe"],
    targetSectors: ["Government", "Military", "Political Parties", "Media"],
    tools: ["X-Agent", "Sofacy", "LoJax", "Drovorub", "Zebrocy"],
    description:
      "Nation-state APT linked to Russian GRU Unit 26165. Responsible for DNC hack (2016), WADA breach, and numerous election-interference operations worldwide.",
    severity: "critical",
    flag: "🇷🇺",
  },
  {
    name: "APT29",
    aliases: ["Cozy Bear", "NOBELIUM", "Midnight Blizzard", "The Dukes"],
    origin: "Russia",
    originCountry: "RU",
    sponsor: "SVR (Foreign Intelligence Service)",
    activeSince: "2008",
    targetRegions: ["USA", "Europe", "NATO", "Global"],
    targetSectors: ["Government", "Think Tanks", "Healthcare", "Technology"],
    tools: ["MiniDuke", "SUNBURST", "GOLDFISH", "WellMess", "WellMail"],
    description:
      "Highly sophisticated SVR-linked group behind the SolarWinds supply chain attack (2020) and persistent diplomatic espionage campaigns globally.",
    severity: "critical",
    flag: "🇷🇺",
  },
  {
    name: "Sandworm",
    aliases: ["VOODOO BEAR", "TeleBots", "Iron Viking", "Seashell Blizzard"],
    origin: "Russia",
    originCountry: "RU",
    sponsor: "GRU Unit 74455",
    activeSince: "2009",
    targetRegions: ["Ukraine", "Europe", "USA"],
    targetSectors: ["Energy", "Critical Infrastructure", "Government", "Media"],
    tools: ["NotPetya", "BlackEnergy", "Industroyer", "CyclopsBlink", "Whispergate"],
    description:
      "Most destructive cyber unit on record. Responsible for NotPetya (~$10B damage), Ukrainian power grid attacks, and Olympic Destroyer malware.",
    severity: "critical",
    flag: "🇷🇺",
  },
  {
    name: "Turla",
    aliases: ["Snake", "Uroburos", "Venomous Bear", "Waterbug"],
    origin: "Russia",
    originCountry: "RU",
    sponsor: "FSB (Federal Security Service)",
    activeSince: "2004",
    targetRegions: ["Europe", "Middle East", "Asia", "USA"],
    targetSectors: ["Government", "Embassies", "Military", "Research"],
    tools: ["Carbon", "Kazuar", "HyperStack", "TinyTurla", "ComRAT"],
    description:
      "Elite FSB-linked group known for extreme operational security. Pioneered satellite-based C2 infrastructure and hijacking of other groups' infrastructure.",
    severity: "critical",
    flag: "🇷🇺",
  },
  {
    name: "Gamaredon",
    aliases: ["Primitive Bear", "Armageddon", "UAC-0010", "Shuckworm"],
    origin: "Russia",
    originCountry: "RU",
    sponsor: "FSB Crimea Branch",
    activeSince: "2013",
    targetRegions: ["Ukraine", "Eastern Europe"],
    targetSectors: ["Government", "Military", "Law Enforcement", "NGOs"],
    tools: ["Pteranodon", "Warzone RAT", "GammaSteel", "ObfusMacro"],
    description:
      "Hyper-active FSB group exclusively targeting Ukraine with extreme operational tempo. Conducts phishing, macro documents, and USB-spreading malware campaigns.",
    severity: "high",
    flag: "🇷🇺",
  },
  {
    name: "APT41",
    aliases: ["Double Dragon", "Winnti", "Barium", "Wicked Panda"],
    origin: "China",
    originCountry: "CN",
    sponsor: "MSS (Ministry of State Security)",
    activeSince: "2012",
    targetRegions: ["USA", "Europe", "Asia", "Global"],
    targetSectors: ["Healthcare", "Technology", "Gaming", "Finance", "Government"],
    tools: ["Winnti", "ShadowPad", "PlugX", "Crosswalk", "KEYPLUG"],
    description:
      "Uniquely conducts both state-sponsored espionage AND financially motivated cybercrime. Indicted by the US DOJ in 2020. Targets vaccine research and video game studios.",
    severity: "critical",
    flag: "🇨🇳",
  },
  {
    name: "APT10",
    aliases: ["Stone Panda", "MenuPass", "Cicada", "POTASSIUM"],
    origin: "China",
    originCountry: "CN",
    sponsor: "MSS Tianjin Bureau",
    activeSince: "2009",
    targetRegions: ["USA", "Europe", "Japan", "India"],
    targetSectors: ["MSPs", "Healthcare", "Defense", "Aerospace"],
    tools: ["QuasarRAT", "PlugX", "ChChes", "HAYMAKER", "RedLeaves"],
    description:
      "Operation Cloud Hopper: compromised managed service providers (MSPs) to pivot into hundreds of client networks globally. Massive intellectual property theft.",
    severity: "critical",
    flag: "🇨🇳",
  },
  {
    name: "Lazarus Group",
    aliases: ["HIDDEN COBRA", "Zinc", "Bureau 121", "Whois Team"],
    origin: "North Korea",
    originCountry: "KP",
    sponsor: "Reconnaissance General Bureau",
    activeSince: "2009",
    targetRegions: ["Global", "USA", "South Korea", "Japan", "Europe"],
    targetSectors: ["Finance", "Cryptocurrency", "Defense", "Media"],
    tools: ["BLINDINGCAN", "HOPLIGHT", "AppleJeus", "Manuscrypt", "WannaCry"],
    description:
      "North Korean state hackers responsible for Sony Pictures hack, WannaCry ransomware, and $2B+ in cryptocurrency theft used to fund the regime's weapons programs.",
    severity: "critical",
    flag: "🇰🇵",
  },
  {
    name: "APT33",
    aliases: ["Elfin", "Refined Kitten", "Peach Sandstorm", "HOLMIUM"],
    origin: "Iran",
    originCountry: "IR",
    sponsor: "IRGC",
    activeSince: "2013",
    targetRegions: ["Middle East", "USA", "Saudi Arabia"],
    targetSectors: ["Aerospace", "Defense", "Energy", "Petrochemical"],
    tools: ["SHAPESHIFT", "DROPSHOT", "TURNEDUP", "NANOCORE", "Shamoon"],
    description:
      "Iranian APT targeting aviation, military, and energy. Known for deploying destructive Shamoon-style disk-wiping malware against Saudi infrastructure.",
    severity: "high",
    flag: "🇮🇷",
  },
  {
    name: "APT34",
    aliases: ["OilRig", "Helix Kitten", "Hazel Sandstorm", "Crambus"],
    origin: "Iran",
    originCountry: "IR",
    sponsor: "Iranian Ministry of Intelligence",
    activeSince: "2014",
    targetRegions: ["Middle East", "USA", "Europe"],
    targetSectors: ["Financial", "Government", "Energy", "Telecom"],
    tools: ["POWRUNER", "BONDUPDATER", "TONEDEAF", "SideTwist", "Saitama"],
    description:
      "Prolific Iranian espionage group targeting Gulf financial and government entities. Known for custom DNS tunneling C2 channels and long-dwell-time intrusions.",
    severity: "high",
    flag: "🇮🇷",
  },
  {
    name: "FIN7",
    aliases: ["Carbanak Group", "Navigator Group", "ITG14"],
    origin: "Eastern Europe",
    originCountry: "UA",
    sponsor: "Criminal Organization",
    activeSince: "2013",
    targetRegions: ["USA", "Europe", "Australia"],
    targetSectors: ["Retail", "Hospitality", "Restaurants", "Finance"],
    tools: ["Carbanak", "GRIFFON", "BATELEUR", "BOOSTWRITE", "Lizar"],
    description:
      "Financially motivated criminal APT responsible for $1B+ in theft from financial institutions and retailers. Operated fake security firm 'Combi Security' as front.",
    severity: "high",
    flag: "🌐",
  },
  {
    name: "OceanLotus",
    aliases: ["APT32", "SeaLotus", "Cobalt Kitty", "Canvas Cyclone"],
    origin: "Vietnam",
    originCountry: "VN",
    sponsor: "Vietnamese Government (attributed)",
    activeSince: "2014",
    targetRegions: ["Southeast Asia", "USA", "Europe"],
    targetSectors: ["Automotive", "Government", "Journalists", "NGOs"],
    tools: ["Ratsnif", "Denis", "WINDSHIELD", "Cobalt Strike", "KerrDown"],
    description:
      "Southeast Asian threat actor targeting foreign governments and private sector for economic and political intelligence. Notable for macOS malware development.",
    severity: "high",
    flag: "🇻🇳",
  },
  {
    name: "Machete",
    aliases: ["El Machete", "APT-C-43"],
    origin: "Latin America",
    originCountry: "BR",
    sponsor: "Unknown (suspected state-linked)",
    activeSince: "2010",
    targetRegions: ["Latin America", "Venezuela", "Ecuador", "Colombia", "Brazil"],
    targetSectors: ["Military", "Government", "Energy", "Intelligence Agencies"],
    tools: ["Machete Backdoor", "PyMachete", "Remote Access Tool"],
    description:
      "Spanish/Portuguese-speaking APT exclusively targeting Latin American military and government entities. Uses social engineering with regional geopolitical lures.",
    severity: "medium",
    flag: "🌎",
  },
];
