/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: MPL-2.0
 */

import Model, { attr } from '@ember-data/model';
import { alias } from '@ember/object/computed';
import { computed } from '@ember/object';
import { inject as service } from '@ember/service';
import lazyCapabilities, { apiPath } from 'vault/macros/lazy-capabilities';
import { expandAttributeMeta } from 'vault/utils/field-to-attrs';

export default Model.extend({
  intl: service(),

  name: attr('string'),
  policy: attr('string'),
  policyType: computed('constructor.modelName', function () {
    return this.constructor.modelName.split('/')[1];
  }),
  updatePath: lazyCapabilities(apiPath`sys/policies/${'policyType'}/${'id'}`, 'id', 'policyType'),
  canDelete: alias('updatePath.canDelete'),
  canEdit: alias('updatePath.canUpdate'),
  canRead: alias('updatePath.canRead'),
  format: computed('policy', function () {
    const policy = this.policy;
    let isJSON;
    try {
      const parsed = JSON.parse(policy);
      if (parsed) {
        isJSON = true;
      }
    } catch {
      // can't parse JSON
      isJSON = false;
    }
    return isJSON ? 'json' : 'hcl';
  }),

  localizedAttributeMeta(attributeNames, labelKeys) {
    return expandAttributeMeta(this, attributeNames).map((attribute) => {
      const labelKey = labelKeys[attribute.name];
      if (!labelKey) {
        return attribute;
      }
      return {
        ...attribute,
        options: {
          ...attribute.options,
          label: this.intl.t(labelKey),
        },
      };
    });
  },
});
