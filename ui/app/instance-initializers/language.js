import en from '../locales/en';
import ru from '../locales/ru';

export function initialize(appInstance) {
  const language = appInstance.lookup('service:language');
  language.intl.addTranslations('en', en);
  language.intl.addTranslations('ru', ru);
  language.intl.setLocale(language.locale === 'en' ? 'en' : ['ru', 'en']);
}

export default { name: 'language', initialize };
