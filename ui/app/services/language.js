import Service, { inject as service } from '@ember/service';
import { tracked } from '@glimmer/tracking';

const COOKIE_KEY = 'locale';
const SUPPORTED = ['en', 'ru'];
const COOKIE_MAX_AGE = 60 * 60 * 24 * 365;

function readCookie(name) {
  if (typeof document === 'undefined') return undefined;
  const prefix = `${name}=`;
  const value = document.cookie.split('; ').find((entry) => entry.startsWith(prefix));
  if (!value) return undefined;
  try {
    return decodeURIComponent(value.slice(prefix.length));
  } catch {
    return undefined;
  }
}

function writeCookie(name, value) {
  if (typeof document !== 'undefined') {
    document.cookie = `${name}=${encodeURIComponent(value)}; Path=/; Max-Age=${COOKIE_MAX_AGE}; SameSite=Lax`;
  }
}

export default class LanguageService extends Service {
  @service intl;
  @tracked locale = 'en';

  constructor() {
    super(...arguments);
    this.locale = this.#initialLocale();
  }

  setLocale(locale) {
    const next = SUPPORTED.includes(locale) ? locale : 'en';
    this.locale = next;
    this.intl.setLocale(next === 'en' ? 'en' : ['ru', 'en']);
    writeCookie(COOKIE_KEY, next);
  }

  #initialLocale() {
    const cookieLocale = readCookie(COOKIE_KEY);
    if (cookieLocale !== undefined) {
      return SUPPORTED.includes(cookieLocale) ? cookieLocale : 'en';
    }

    const browserLocale = typeof navigator === 'undefined' ? undefined : navigator.language;
    const browser = browserLocale?.split('-')[0];
    return SUPPORTED.includes(browser) ? browser : 'en';
  }
}
