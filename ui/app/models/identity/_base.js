/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: MPL-2.0
 */

import Model from '@ember-data/model';
import { assert } from '@ember/debug';
import { computed } from '@ember/object';
import { inject as service } from '@ember/service';
import { expandAttributeMeta } from 'vault/utils/field-to-attrs';

export default Model.extend({
  intl: service(),

  formFields: computed(function () {
    return assert('formFields should be overridden', false);
  }),

  fields: computed('formFields', 'formFields.[]', 'intl.locale', function () {
    return expandAttributeMeta(this, this.formFields).map((attr) => {
      const { labelKey, helpTextKey } = attr.options || {};
      if (!labelKey && !helpTextKey) {
        return attr;
      }
      return {
        ...attr,
        options: {
          ...attr.options,
          label: labelKey ? this.intl.t(labelKey) : attr.options.label,
          helpText: helpTextKey ? this.intl.t(helpTextKey) : attr.options.helpText,
        },
      };
    });
  }),

  identityType: computed('constructor.modelName', function () {
    const modelType = this.constructor.modelName.split('/')[1];
    return modelType;
  }),
});
