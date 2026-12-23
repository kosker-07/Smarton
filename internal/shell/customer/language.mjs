const key = 'smarton.language';
const supported = value => value === 'en' || value === 'tr';

export function initialLanguage(browser) {
  try {
    const saved = browser.localStorage.getItem(key);
    if (supported(saved)) return saved;
  } catch {
    // Storage may be unavailable even when reading the property.
  }
  return /^tr(?:-|$)/i.test(browser.navigator.language) ? 'tr' : 'en';
}

export function selectLanguage(browser, language, render) {
  if (!supported(language)) return;
  render(language);
  try {
    browser.localStorage.setItem(key, language);
  } catch {
    // Keep the user's choice for the current page.
  }
}
