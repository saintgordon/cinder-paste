/** Authored line icons on a 24px grid, drawn with one 1.5px stroke (see styles.css .icon). */

const i = (...paths: string[]) => ({ viewBox: '0 0 24 24', paths });

export const icons = {
  // Clock: expiry.
  clock: i('M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18Z', 'M12 7.5V12l3 2'),
  // Eye with one closing lid: read once.
  once: i('M2.5 12s3.5-6.5 9.5-6.5S21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12Z', 'M12 14.5a2.5 2.5 0 1 0 0-5 2.5 2.5 0 0 0 0 5Z', 'M4 20 20 4'),
  // Key: password.
  key: i('M14.5 13.5a5 5 0 1 0-4.6-3.1L3.5 16.8V20.5h3.7l.8-.8v-2h2v-2h2l.9-.9a5 5 0 0 0 1.6.2Z', 'M16.5 8.5h.01'),
  copy: i('M8.5 8.5h11v11h-11z', 'M15.5 8.5v-4h-11v11h4'),
  check: i('M4.5 12.5l5 5 10-11'),
  link: i('M10 14a4.5 4.5 0 0 0 6.4 0l3.2-3.2a4.5 4.5 0 0 0-6.4-6.4L12 5.6', 'M14 10a4.5 4.5 0 0 0-6.4 0l-3.2 3.2a4.5 4.5 0 0 0 6.4 6.4l1.2-1.2'),
  plus: i('M12 5v14', 'M5 12h14'),
  doc: i('M6.5 3.5h7l4 4v13h-11z', 'M13.5 3.5v4h4', 'M9 12.5h6', 'M9 16h6'),
  eye: i('M2.5 12s3.5-6.5 9.5-6.5S21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12Z', 'M12 14.5a2.5 2.5 0 1 0 0-5 2.5 2.5 0 0 0 0 5Z'),
  trash: i('M4.5 6.5h15', 'M9.5 6.5V4h5v2.5', 'M6.5 6.5l1 13h9l1-13'),
  out: i('M14.5 4.5h5v15h-5', 'M10 8l-4 4 4 4', 'M6 12h10'),
  alert: i('M12 3.5l9.5 16.5h-19z', 'M12 10v4.5', 'M12 17.5h.01'),
  chevron: i('M6.5 9.5l5.5 5.5 5.5-5.5'),
  // Return arrow: back to the footnote reference.
  back: i('M9.5 5.5 5 10l4.5 4.5', 'M5 10h9.5a4.5 4.5 0 0 1 0 9H12'),
  shield: i('M12 3l7.5 3v5.5c0 4.5-3.2 8.2-7.5 9.5-4.3-1.3-7.5-5-7.5-9.5V6z'),
};
