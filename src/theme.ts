import pc from "picocolors";

export type ThemeName = "blue" | "purple";

export interface Palette {
  enabled: boolean;
  theme: ThemeName;
  accent: (s: string) => string;
  pill: (s: string) => string;
  green: (s: string) => string;
  yellow: (s: string) => string;
  red: (s: string) => string;
  gray: (s: string) => string;
  rail: (s: string) => string; // CHANGED
  bold: (s: string) => string;
}

function supportsTrueColor(): boolean {
  const ct = (process.env.COLORTERM ?? "").toLowerCase();
  return ct === "truecolor" || ct === "24bit" || Boolean(process.env.WT_SESSION);
}

export function createPalette(theme: ThemeName = "blue", noColor = false): Palette {
  const disabled = noColor || Boolean(process.env.NO_COLOR);
  if (disabled) {
    const id = (s: string) => s;
    return {
      enabled: false,
      theme,
      accent: id,
      pill: id,
      green: id,
      yellow: id,
      red: id,
      gray: id,
      rail: id, // CHANGED
      bold: id,
    };
  }

  const tc = supportsTrueColor();
  const wrap = (ansi: string, fallback: (s: string) => string) =>
    tc ? (s: string) => `${ansi}${s}\x1b[0m` : fallback;

  const accent =
    theme === "purple"
      ? wrap("\x1b[38;2;167;139;250m", pc.magentaBright)
      : wrap("\x1b[38;2;10;132;255m", pc.blueBright);

  const pill =
    theme === "purple"
      ? wrap("\x1b[48;2;139;108;193m\x1b[38;2;10;10;13m\x1b[1m", (s: string) => pc.bgMagenta(pc.white(pc.bold(s)))) // CHANGED
      : wrap("\x1b[48;2;10;132;255m\x1b[38;2;10;10;13m\x1b[1m", (s: string) => pc.bgBlue(pc.white(pc.bold(s)))); // CHANGED

  return {
    enabled: true,
    theme,
    accent,
    pill,
    green: wrap("\x1b[38;2;48;209;88m", pc.green),
    yellow: wrap("\x1b[38;2;255;159;10m", pc.yellow),
    red: wrap("\x1b[38;2;255;69;58m", pc.red),
    gray: wrap("\x1b[38;2;161;161;166m", pc.gray), // CHANGED
    rail: wrap("\x1b[38;2;99;99;102m", pc.gray), // CHANGED
    bold: pc.bold,
  };
}
