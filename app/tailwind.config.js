/**
 * Paleta NETLoom «Nórdico»: grises fríos con tinte azul noche y acento cobalto.
 * Se redefinen las escalas `slate`, `cyan` e `indigo` para que todos los
 * componentes tomen la paleta nueva sin tocar cada clase.
 */
const nordic = {
  50: "#F7F8FA", 100: "#EEF1F6", 200: "#E3E7EE", 300: "#C9D0DB", 400: "#949DB0",
  500: "#5F687D", 600: "#46506A", 700: "#343D55", 800: "#1F2A43", 900: "#0F1B33", 950: "#0A1226",
};
const cobalt = {
  50: "#EEF3FF", 100: "#DCE6FF", 200: "#BCCEFF", 300: "#94B1FF", 400: "#6B8FFF",
  500: "#3D72FF", 600: "#2A5FE8", 700: "#1F4CC4", 800: "#1C3F9C", 900: "#1B377B", 950: "#13224A",
};
export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  darkMode: ["class"],
  theme: {
    extend: {
      fontFamily: {
        display: ['"Manrope Variable"', '"Inter Variable"', "system-ui", "sans-serif"],
        sans: ['"Inter Variable"', '"Inter"', '"Segoe UI Variable"', '"Segoe UI"', "system-ui", "sans-serif"],
        mono: ['"JetBrains Mono"', '"Cascadia Code"', "Consolas", "monospace"],
      },
      colors: { ink: "#0A1226", slate: nordic, cyan: cobalt, indigo: cobalt },
      keyframes: {
        ripple: { "0%": { transform: "scale(.85)", opacity: ".55" }, "100%": { transform: "scale(1.45)", opacity: "0" } },
        "fade-up": { "0%": { opacity: 0, transform: "translateY(6px)" }, "100%": { opacity: 1, transform: "none" } },
        orbit: { to: { transform: "rotate(360deg)" } },
      },
      animation: {
        ripple: "ripple 2.4s cubic-bezier(.2,.6,.3,1) infinite",
        "fade-up": "fade-up .28s ease-out both",
        orbit: "orbit 1.4s linear infinite",
      },
    },
  },
  plugins: [],
};
