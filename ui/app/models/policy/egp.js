/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: MPL-2.0
 */

import { attr } from '@ember-data/model';
import { computed } from '@ember/object';

import PolicyModel from './rgp';

export default PolicyModel.extend({
  paths: attr({
    editType: 'stringArray',
  }),
  additionalAttrs: computed('intl.locale', function () {
    return this.localizedAttributeMeta(['enforcementLevel', 'paths'], {
      enforcementLevel: 'policies.fields.enforcementLevel',
      paths: 'policies.paths',
    });
  }),
});
