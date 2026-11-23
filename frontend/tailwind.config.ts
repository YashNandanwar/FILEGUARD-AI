import type { Config } from "tailwindcss";

const config: Config = {
  darkMode: "class",
  content: [
    "./pages/**/*.{js,ts,jsx,tsx,mdx}",
    "./components/**/*.{js,ts,jsx,tsx,mdx}",
    "./app/**/*.{js,ts,jsx,tsx,mdx}",
  ],
  theme: {
    extend: {
      colors: {
        cyber: {
          dark: {
            900: "#0B1020", // Main dark bg
            800: "#10182B", // Sidebar
            700: "#151F35", // Cards
            600: "#1E2C4A", // Hover cards / borders
            500: "#2B3D63",
          },
          light: {
            bg: "#F5F7FC",
            sidebar: "#FFFFFF",
            card: "#FFFFFF",
            border: "#E2E8F0",
            hover: "#F1F5F9",
          },
          primary: {
            DEFAULT: "#6366F1",
            dark: "#4F46E5",
            light: "#818CF8",
          },
          accent: {
            DEFAULT: "#22D3EE",
            dark: "#0891B2",
            light: "#67E8F9",
          },
          safe: "#22C55E",
          warning: "#F59E0B",
          danger: "#EF4444",
        },
      },
      fontFamily: {
        mono: ["var(--font-mono)", "JetBrains Mono", "Courier New", "monospace"],
      },
      boxShadow: {
        glow: "0 0 20px -5px rgba(99, 102, 241, 0.35)",
        "glow-cyan": "0 0 20px -5px rgba(34, 211, 238, 0.35)",
        "glow-danger": "0 0 20px -5px rgba(239, 68, 68, 0.4)",
        "glow-safe": "0 0 20px -5px rgba(34, 197, 94, 0.4)",
      },
    },
  },
  plugins: [],
};

export default config;
