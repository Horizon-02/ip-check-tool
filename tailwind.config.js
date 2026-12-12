/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,ts,jsx,tsx}'],
  theme: {
    extend: {
      colors: {
        surface: {
          DEFAULT: '#ffffff',
          raised: '#f7f7f8',
          overlay: '#ffffff',
        },
        ash: {
          50: '#151515',
          100: '#151515',
          200: '#303036',
          300: '#45454b',
          400: '#62626a',
          500: '#62626a',
          600: '#6c6c74',
          700: '#b8b8be',
          800: '#e7e7ea',
          900: '#f7f7f8',
        },
        accent: {
          teal: '#303036',
          blue: '#62626a',
          purple: '#45454b',
          rose: '#151515',
          amber: '#62626a',
        },
      },
      fontFamily: {
        sans: ['Segoe UI Variable Display', 'SF Pro Display', 'PingFang SC', 'Microsoft YaHei UI', 'system-ui', 'sans-serif'],
        mono: ['Cascadia Code', 'Consolas', 'ui-monospace', 'monospace'],
      },
    },
  },
  plugins: [],
}
