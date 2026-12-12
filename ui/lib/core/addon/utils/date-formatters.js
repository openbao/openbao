/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: MPL-2.0
 */

import { format, parseISO } from 'date-fns';

export const ARRAY_OF_MONTHS = [
  'January',
  'February',
  'March',
  'April',
  'May',
  'June',
  'July',
  'August',
  'September',
  'October',
  'November',
  'December',
];

// Return localized month names while keeping ARRAY_OF_MONTHS as a stable fallback.
export function getMonthNames(locale = 'en') {
  const formatter = new Intl.DateTimeFormat(locale, { month: 'long' });
  return ARRAY_OF_MONTHS.map((fallback, index) => {
    try {
      return formatter.format(new Date(2020, index, 1));
    } catch {
      return fallback;
    }
  });
}

// convert API timestamp ( '2021-03-21T00:00:00Z' ) to date object, optionally format
export const parseAPITimestamp = (timestamp, style) => {
  if (typeof timestamp !== 'string') return;
  const date = parseISO(timestamp.split('T')[0]);
  if (!style) return date;
  return format(date, style);
};

// convert M/yy (format of dates in charts) to 'Month yyyy' (format in tooltip)
export function formatChartDate(date, locale = 'en') {
  const array = date.split('/');
  array.splice(1, 0, '01');
  const dateString = array.join('/');
  return new Intl.DateTimeFormat(locale, { month: 'long', year: 'numeric' }).format(new Date(dateString));
}
