/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: MPL-2.0
 */

import Model, { attr } from '@ember-data/model';
import { inject as service } from '@ember/service';
import { computed } from '@ember/object';
import { expandAttributeMeta } from 'vault/utils/field-to-attrs';
import { translateModelFields } from 'vault/utils/translate-model-fields';
const CREDENTIAL_TYPES = [
  {
    value: 'iam_user',
    displayNameKey: 'engines.awsUi.iamUser',
  },
  {
    value: 'assumed_role',
    displayNameKey: 'engines.awsUi.assumedRole',
  },
  {
    value: 'federation_token',
    displayNameKey: 'engines.awsUi.federationToken',
  },
];

const DISPLAY_FIELDS = ['accessKey', 'secretKey', 'securityToken', 'leaseId', 'renewable', 'leaseDuration'];
export default Model.extend({
  intl: service(),
  helpTextKey: 'engines.awsUi.helpText',
  role: attr('object', {
    readOnly: true,
  }),

  credentialType: attr('string', {
    defaultValue: 'iam_user',
    possibleValues: CREDENTIAL_TYPES,
    readOnly: true,
  }),

  roleArn: attr('string', {
    labelKey: 'engines.awsUi.roleArn',
    helpTextKey: 'engines.awsUi.roleArnHelp',
  }),

  ttl: attr({
    editType: 'ttl',
    defaultValue: '3600s',
    setDefault: true,
    labelKey: 'engines.awsUi.ttl',
    helpTextKey: 'engines.awsUi.ttlHelp',
  }),
  leaseId: attr('string'),
  renewable: attr('boolean'),
  leaseDuration: attr('number'),
  accessKey: attr('string'),
  secretKey: attr('string'),
  securityToken: attr('string'),

  attrs: computed('credentialType', 'accessKey', 'securityToken', function () {
    const type = this.credentialType;
    const fieldsForType = {
      iam_user: ['credentialType'],
      assumed_role: ['credentialType', 'ttl', 'roleArn'],
      federation_token: ['credentialType', 'ttl'],
    };
    if (this.accessKey || this.securityToken) {
      return translateModelFields(expandAttributeMeta(this, DISPLAY_FIELDS.slice(0)), this.intl);
    }
    return translateModelFields(expandAttributeMeta(this, fieldsForType[type].slice(0)), this.intl);
  }),

  toCreds: computed('accessKey', 'secretKey', 'securityToken', 'leaseId', function () {
    const props = {
      accessKey: this.accessKey,
      secretKey: this.secretKey,
      securityToken: this.securityToken,
      leaseId: this.leaseId,
    };
    const propsWithVals = Object.keys(props).reduce((ret, prop) => {
      if (props[prop]) {
        ret[prop] = props[prop];
        return ret;
      }
      return ret;
    }, {});
    return JSON.stringify(propsWithVals, null, 2);
  }),
});
