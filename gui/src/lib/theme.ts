type Rgb = [number, number, number];

function hexToRgb(hex: string): Rgb | null {
  const value = hex.trim();
  if (!/^#[0-9a-fA-F]{6}$/.test(value)) return null;
  return [
    parseInt(value.slice(1, 3), 16),
    parseInt(value.slice(3, 5), 16),
    parseInt(value.slice(5, 7), 16),
  ];
}

function mix(a: Rgb, b: Rgb, t: number): Rgb {
  return [
    Math.round(a[0] + (b[0] - a[0]) * t),
    Math.round(a[1] + (b[1] - a[1]) * t),
    Math.round(a[2] + (b[2] - a[2]) * t),
  ];
}

function css(rgb: Rgb): string {
  return `rgb(${rgb[0]}, ${rgb[1]}, ${rgb[2]})`;
}

function luminance(rgb: Rgb): number {
  const channel = (c: number) => {
    const s = c / 255;
    return s <= 0.03928 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4);
  };
  return 0.2126 * channel(rgb[0]) + 0.7152 * channel(rgb[1]) + 0.0722 * channel(rgb[2]);
}

/** Applies the two user-chosen colors and derives flat, readable tokens. */
export function applyTheme(accentHex: string, backgroundHex: string) {
  if (typeof document === "undefined") return;
  const accent = hexToRgb(accentHex);
  const background = hexToRgb(backgroundHex);
  if (!accent || !background) return;

  const light = luminance(background) > 0.45;
  const ink: Rgb = light ? [0, 0, 0] : [255, 255, 255];
  const danger: Rgb = light ? [185, 28, 28] : [248, 113, 113];
  const accentInk: Rgb = luminance(accent) > 0.5 ? [10, 12, 14] : [255, 255, 255];

  const vars: Record<string, string> = {
    "--bg": css(background),
    "--text": css(mix(background, ink, 0.93)),
    "--muted": css(mix(background, ink, 0.64)),
    "--faint": css(mix(background, ink, 0.44)),
    "--placeholder": css(mix(background, ink, 0.34)),
    "--border": css(mix(background, ink, 0.17)),
    "--border-soft": css(mix(background, ink, 0.1)),
    "--border-strong": css(mix(background, ink, 0.28)),
    "--field": css(mix(background, ink, 0.05)),
    "--accent": css(accent),
    "--accent-ink": css(accentInk),
    "--danger": css(danger),
    "--danger-bg": css(mix(background, danger, 0.13)),
  };

  const root = document.documentElement;
  for (const [key, value] of Object.entries(vars)) {
    root.style.setProperty(key, value);
  }
  root.style.colorScheme = light ? "light" : "dark";
}