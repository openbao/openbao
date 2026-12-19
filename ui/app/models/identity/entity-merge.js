/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: MPL-2.0
 */

import { attr } from '@ember-data/model';
import { computed } from '@ember/object';
import IdentityModel from './_base';

export default IdentityModel.extend({
  formFields: computed(function () {
    return ['toEntityId', 'fromEntityIds', 'force'];
  }),
  toEntityId: attr('string', {
    labelKey: 'identity.fields.entityToMergeTo',
  }),
  fromEntityIds: attr({
    labelKey: 'identity.fields.entitiesToMergeFrom',
    editType: 'stringArray',
  }),
  force: attr('boolean', {
    labelKey: 'identity.fields.keepMfaSecrets',
    defaultValue: false,
  }),
});
