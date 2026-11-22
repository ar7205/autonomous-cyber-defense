/** @type {import('tailwindcss').Config} */
export default {
  content: [
    "./index.html",
    "./src/**/*.{js,ts,jsx,tsx}",
  ],
  theme: {
    extend: {
      colors: {
        soc: {
          bg: '#0D0F12',
          sidebar: '#101216',
          card: '#181B20',
          elevated: '#20242B',
          hover: '#292E36',
          border: '#30343B',
          primary: '#F3F4F6',
          secondary: '#A1A1AA',
          muted: '#71717A',
          accent: '#A5B4FC',
          cyan: '#818CF8',
          success: '#34D399',
          warning: '#FBBF24',
          danger: '#FB7185',
        },
      },
      fontFamily: {
        sans: ['Inter', 'system-ui', '-apple-system', 'BlinkMacSystemFont', 'Segoe UI', 'Roboto', 'sans-serif'],
        mono: ['JetBrains Mono', 'Fira Code', 'Consolas', 'monospace'],
      },
    },
  },
  plugins: [],
};

