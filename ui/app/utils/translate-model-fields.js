const TRANSLATABLE_OPTIONS = {
  labelKey: 'label',
  detailsLabelKey: 'detailsLabel',
  subTextKey: 'subText',
  defaultSubTextKey: 'defaultSubText',
  helpTextKey: 'helpText',
  helperTextKey: 'helperTextEnabled',
  helperTextEnabledKey: 'helperTextEnabled',
  helperTextDisabledKey: 'helperTextDisabled',
  placeholderTextKey: 'placeholderText',
  labelDisabledKey: 'labelDisabled',
  defaultShownKey: 'defaultShown',
};

/**
 * Returns field metadata with any `*Key` option resolved through ember-intl.
 * Keys are resolved on each call so field labels follow locale changes.
 *
 * @param {Array} fields - expanded attribute metadata
 * @param {Object} intl - ember-intl service
 * @returns {Array} translated field metadata
 */
export function translateModelFields(fields, intl) {
  if (!fields || !intl) return fields;

  return fields.map((field) => {
    const options = field.options || {};
    const translated = { ...options };
    let hasTranslation = false;

    for (const [keyOption, optionName] of Object.entries(TRANSLATABLE_OPTIONS)) {
      if (options[keyOption]) {
        translated[optionName] = intl.t(options[keyOption]);
        hasTranslation = true;
      }
    }

    return hasTranslation ? { ...field, options: translated } : field;
  });
}

/**
 * Translates the fields within each `{ groupName: fields }` entry without
 * changing the group name, which is used as an internal identifier.
 *
 * @param {Array} groups - field groups from field-to-attrs
 * @param {Object} intl - ember-intl service
 * @returns {Array} field groups with translated field metadata
 */
export function translateModelFieldGroups(groups, intl) {
  if (!groups || !intl) return groups;

  return groups.map((group) => {
    return Object.fromEntries(
      Object.entries(group).map(([name, fields]) => [name, translateModelFields(fields, intl)])
    );
  });
}
