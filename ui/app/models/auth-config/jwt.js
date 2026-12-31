/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: MPL-2.0
 */

import { attr } from '@ember-data/model';
import { inject as service } from '@ember/service';
import { computed } from '@ember/object';
import AuthConfig from '../auth-config';
import fieldToAttrs from 'vault/utils/field-to-attrs';
import { translateModelFieldGroups } from 'vault/utils/translate-model-fields';
import { combineFieldGroups } from 'vault/utils/openapi-to-attrs';

export default AuthConfig.extend({
  intl: service(),
  useOpenAPI: true,
  oidcDiscoveryUrl: attr('string', {
    labelKey: 'access.authConfig.oidcDiscoveryUrl',
    helpTextKey: 'access.authConfig.oidcDiscoveryUrlHelp',
  }),

  oidcClientId: attr('string', {
    labelKey: 'access.authConfig.oidcClientId',
  }),

  oidcClientSecret: attr('string', {
    labelKey: 'access.authConfig.oidcClientSecret',
  }),
  oidcDiscoveryCaPem: attr('string', {
    labelKey: 'access.authConfig.oidcDiscoveryCaPem',
    editType: 'file',
    helpTextKey: 'access.authConfig.oidcDiscoveryCaPemHelp',
  }),
  jwtValidationPubkeys: attr({
    labelKey: 'access.authConfig.jwtValidationPubkeys',
    editType: 'stringArray',
  }),

  jwtSupportedAlgs: attr({
    labelKey: 'access.authConfig.jwtSupportedAlgs',
  }),
  boundIssuer: attr('string', {
    helpTextKey: 'access.authConfig.boundIssuerHelp',
  }),
  fieldGroups: computed('constructor.modelName', 'newFields', function () {
    const type = this.constructor.modelName.split('/')[1].toUpperCase();
    let groups = [
      {
        default: ['oidcDiscoveryUrl', 'defaultRole'],
      },
      {
        [`${type} Options`]: [
          'oidcClientId',
          'oidcClientSecret',
          'oidcDiscoveryCaPem',
          'jwtValidationPubkeys',
          'jwtSupportedAlgs',
          'boundIssuer',
        ],
      },
    ];

    if (this.newFields) {
      groups = combineFieldGroups(groups, this.newFields, []);
    }
    return translateModelFieldGroups(fieldToAttrs(this, groups), this.intl);
  }),
});
