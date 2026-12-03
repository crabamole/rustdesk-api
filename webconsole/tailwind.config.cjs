/*!
=========================================================
* © 2024 Ronan LE MEILLAT for SCTG Development
=========================================================
This website use:
- Vite, Vue3, FontAwesome 6, TailwindCss 3
- And many others
*/
/** @type {import('tailwindcss').Config} */
module.exports = {
  content: ['./index.html', './src/**/*.{vue,js,ts,jsx,tsx}'],
  // safelist: (process.env.NODE_ENV !== 'development') ? [] : [{ pattern: /.*/ }], // DON'T DO THAT FOR NORMAL DEVELOPMENT - ONLY FOR LIVE MODIFICATIONS IN DEVTOOLS
  theme: {
    extend: {
      colors: Object.fromEntries(
        ['bg','panel','line','fg','muted','accent','ok','warn','danger','idle']
          .flatMap((n) => [[n, `rgb(var(--${n}) / <alpha-value>)`], [`${n}-soft`, `rgb(var(--${n}) / 0.15)`]])
      ),
      fontFamily: {
        sans: ['Inter', 'ui-sans-serif', 'system-ui', 'sans-serif'],
        mono: ['"JetBrains Mono"', 'ui-monospace', 'SFMono-Regular', 'monospace'],
      },
      fontSize: {
        55: '55rem',
        xs: '.75rem',
        xxs: '.5rem'
      },
      opacity: {
        80: '.8'
      },
      zIndex: {
        2: 2,
        3: 3,
        998: 998,
        999: 999
      },
      inset: {
        '-100': '-100%',
        '-225-px': '-225px',
        '-160-px': '-160px',
        '-150-px': '-150px',
        '-94-px': '-94px',
        '-50-px': '-50px',
        '-29-px': '-29px',
        '-20-px': '-20px',
        '25-px': '25px',
        '40-px': '40px',
        '95-px': '95px',
        '145-px': '145px',
        '195-px': '195px',
        '210-px': '210px',
        '260-px': '260px',
        '1/5': '20%'
      },
      height: {
        120: '30rem',
        140: '35rem',
        160: '40rem',
        '95-px': '95px',
        '70-px': '70px',
        '350-px': '350px',
        '500-px': '500px',
        '600-px': '600px',
        'screen-1/2': '50vh',
        'screen-1/3': 'calc(100vh / 3)',
        'screen-2/3': 'calc(2 * 100vh / 3)',
        'screen-1/4': 'calc(100vh / 4)',
        'screen-3/4': 'calc(3 * 100vh / 4)',
        'screen-1/5': 'calc(100vh / 5)',
        'screen-2/5': 'calc(2 * 100vh / 5)',
        'screen-3/5': 'calc(3 * 100vh / 5)',
        'screen-4/5': 'calc(4 * 100vh / 5)',
        'screen-1/6': 'calc(100vh / 6)',
        'screen-5/6': 'calc(5 * 100vh / 6)',
        'screen-1/7': 'calc(100vw / 7)',
        'screen-1/8': 'calc(100vw / 8)'
      },
      minHeight: {
        '95-px': '95px',
        '70-px': '70px',
        '350-px': '350px',
        '500-px': '500px',
        '600-px': '600px',
        'screen-75': '75vh',
        'screen-1/2': '50vh',
        'screen-1/3': 'calc(100vh / 3)',
        'screen-2/3': 'calc(2 * 100vh / 3)',
        'screen-1/4': 'calc(100vh / 4)',
        'screen-3/4': 'calc(3 * 100vh / 4)',
        'screen-1/5': 'calc(100vh / 5)',
        'screen-2/5': 'calc(2 * 100vh / 5)',
        'screen-3/5': 'calc(3 * 100vh / 5)',
        'screen-4/5': 'calc(4 * 100vh / 5)',
        'screen-1/6': 'calc(100vh / 6)',
        'screen-5/6': 'calc(5 * 100vh / 6)',
        'screen-1/8': 'calc(100vh / 8)'
      },
      maxHeight: {
        '860-px': '860px',
        'screen-75': '75vh',
        'screen-90': '90vh',
        'screen-95': '95vh',
        'screen-1/2': '50vh',
        'screen-1/3': 'calc(100vh / 3)',
        'screen-2/3': 'calc(2 * 100vh / 3)',
        'screen-1/4': 'calc(100vh / 4)',
        'screen-3/4': 'calc(3 * 100vh / 4)',
        'screen-1/5': 'calc(100vh / 5)',
        'screen-2/5': 'calc(2 * 100vh / 5)',
        'screen-3/5': 'calc(3 * 100vh / 5)',
        'screen-4/5': 'calc(4 * 100vh / 5)',
        'screen-1/6': 'calc(100vh / 6)',
        'screen-5/6': 'calc(5 * 100vh / 6)',
        'screen-1/8': 'calc(100vh / 8)',
        'screen-11/25': 'calc(11*100vh / 25)'
      },
      width: {
        92: '23rem',
        94: '23.5rem'
      },
      maxWidth: {
        '100-px': '100px',
        '120-px': '120px',
        '150-px': '150px',
        '180-px': '180px',
        '200-px': '200px',
        '210-px': '210px',
        '580-px': '580px',
        '1/2': '50%',
        '1/3': '33.33%',
        '2/3': '66.66%',
        '5/18': '27.78%',
        '3/4': '75%'
      },
      minWidth: {
        '140-px': '140px',
        '1600-px': '1600px',
        24: '6rem',
        32: '8rem',
        34: '8.5rem',
        36: '9rem',
        48: '12rem',
        '1/2': '50%',
        '1/3': '33.33%',
        '2/3': '66.66%',
        '3/4': '75%'
      },
      backgroundSize: {
        full: '100%'
      },
      margin: {
        100: '25rem'
      },
      aspectRatio: {
        '4/3': '4 / 3'
      },
      borderRadius: {
        '4xl': '2rem'
      },
      borderWidth: {
        3: '3px',
        6: '6px'
      },
      spacing: {
        'n1': '0.19rem', // a bit less than p-1
      }
    }
  },
  variants: [
    'responsive',
    'group-hover',
    'focus-within',
    'first',
    'last',
    'odd',
    'even',
    'hover',
    'focus',
    'active',
    'visited',
    'disabled'
  ],
  plugins: [
    require('@tailwindcss/forms'),
    require('@tailwindcss/typography'),
    require('flowbite/plugin')
  ]
}
