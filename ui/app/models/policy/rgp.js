/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: MPL-2.0
 */

import { attr } from '@ember-data/model';
import { computed } from '@ember/object';

import PolicyModel from '../policy';

export default PolicyModel.extend({
  enforcementLevel: attr('string', {
    possibleValues: ['advisory', 'soft-mandatory', 'hard-mandatory'],
    defaultValue: 'hard-mandatory',
  }),

  additionalAttrs: computed('intl.locale', function () {
    return this.localizedAttributeMeta(['enforcementLevel'], {
      enforcementLevel: 'policies.fields.enforcementLevel',
    });
  }),
});
