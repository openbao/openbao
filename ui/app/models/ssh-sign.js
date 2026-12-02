/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: MPL-2.0
 */

import Model, { attr } from '@ember-data/model';
import { inject as service } from '@ember/service';
import { computed } from '@ember/object';
import { expandAttributeMeta } from 'vault/utils/field-to-attrs';
import { translateModelFields } from 'vault/utils/translate-model-fields';
const CREATE_FIELDS = [
  'publicKey',
  'keyId',
  'validPrincipals',
  'certType',
  'criticalOptions',
  'extensions',
  'ttl',
];

const DISPLAY_FIELDS = ['signedKey', 'leaseId', 'renewable', 'leaseDuration', 'serialNumber'];

export default Model.extend({
  intl: service(),
  role: attr('object', {
    readOnly: true,
  }),
  publicKey: attr('string', {
    labelKey: 'engines.sshUi.publicKey',
    editType: 'textarea',
  }),
  ttl: attr({
    labelKey: 'engines.sshUi.ttl',
    editType: 'ttl',
  }),
  validPrincipals: attr('string'),
  certType: attr('string', {
    defaultValue: 'user',
    labelKey: 'engines.sshUi.certificateType',
    possibleValues: ['user', 'host'],
  }),
  keyId: attr('string', {
    labelKey: 'engines.sshUi.keyId',
  }),
  criticalOptions: attr('object'),
  extensions: attr('object'),

  leaseId: attr('string', {
    labelKey: 'engines.sshUi.leaseId',
  }),
  renewable: attr('boolean'),
  leaseDuration: attr('number'),
  serialNumber: attr('string'),
  signedKey: attr('string'),

  attrs: computed('signedKey', function () {
    const keys = this.signedKey ? DISPLAY_FIELDS.slice(0) : CREATE_FIELDS.slice(0);
    return translateModelFields(expandAttributeMeta(this, keys), this.intl);
  }),
});
