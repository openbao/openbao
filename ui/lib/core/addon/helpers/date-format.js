/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: MPL-2.0
 */

import Helper from '@ember/component/helper';
import { inject as service } from '@ember/service';
import { format, parseISO } from 'date-fns';
import { enUS } from 'date-fns/locale/en-US';
import { ru } from 'date-fns/locale/ru';

const DATE_FNS_LOCALES = { en: enUS, ru };

export function dateFormat([date, style], { isFormatted = false, withTimeZone = false, locale = 'en' } = {}) {
  const dateFnsLocale = DATE_FNS_LOCALES[locale] || enUS;
  // see format breaking in upgrade to date-fns 2.x https://github.com/date-fns/date-fns/blob/master/CHANGELOG.md#changed-5
  if (isFormatted) {
    return format(new Date(date), style, { locale: dateFnsLocale });
  }
  let number = typeof date === 'string' ? parseISO(date) : date;
  if (!number) {
    return;
  }
  if (number.toString().length === 10) {
    number = new Date(number * 1000);
  }
  let zone; // local timezone ex: 'PST'
  try {
    const parts = number.toLocaleTimeString(locale, { timeZoneName: 'short' }).split(' ');
    zone = ' ' + parts[parts.length - 1];
  } catch {
    zone = '';
  }
  zone = withTimeZone ? zone : '';
  return format(number, style, { locale: dateFnsLocale }) + zone;
}

export default class DateFormatHelper extends Helper {
  @service intl;

  compute([date, style], options) {
    return dateFormat([date, style], {
      ...options,
      locale: this.intl.primaryLocale || 'en',
    });
  }
}
