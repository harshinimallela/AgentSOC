/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html","./src/**/*.{js,jsx,ts,tsx}"],
  darkMode: "class",
  theme: {
    extend: {
      colors: {
        brand: { primary:"#38bdf8", success:"#22c55e", danger:"#ef4444", warning:"#f97316" }
      },
      fontFamily: { mono: ["'Space Mono'","'Fira Code'","monospace"] }
    }
  },
  plugins: []
}
