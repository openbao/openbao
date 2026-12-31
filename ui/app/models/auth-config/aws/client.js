/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: MPL-2.0
 */

import { attr } from '@ember-data/model';
import { inject as service } from '@ember/service';
import { computed } from '@ember/object';
import AuthConfig from '../../auth-config';
import fieldToAttrs from 'vault/utils/field-to-attrs';
import { translateModelFieldGroups } from 'vault/utils/translate-model-fields';

export default AuthConfig.extend({
  intl: service(),
  secretKey: attr('string'),
  accessKey: attr('string'),
  endpoint: attr('string', {
    labelKey: 'access.authConfig.ec2Endpoint',
  }),
  iamEndpoint: attr('string', {
    labelKey: 'access.authConfig.iamEndpoint',
  }),
  stsEndpoint: attr('string', {
    labelKey: 'access.authConfig.stsEndpoint',
  }),
  iamServerIdHeaderValue: attr('string', {
    labelKey: 'access.authConfig.iamServerIdHeaderValue',
  }),

  fieldGroups: computed(function () {
    const groups = [
      { default: ['accessKey', 'secretKey'] },
      { 'AWS Options': ['endpoint', 'iamEndpoint', 'stsEndpoint', 'iamServerIdHeaderValue'] },
    ];

    return translateModelFieldGroups(fieldToAttrs(this, groups), this.intl);
  }),
});
