/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: MPL-2.0
 */

import { attr } from '@ember-data/model';
import { inject as service } from '@ember/service';
import { computed } from '@ember/object';
import AuthConfig from '../auth-config';
import { combineFieldGroups } from 'vault/utils/openapi-to-attrs';
import fieldToAttrs from 'vault/utils/field-to-attrs';
import { translateModelFieldGroups } from 'vault/utils/translate-model-fields';

export default AuthConfig.extend({
  intl: service(),
  useOpenAPI: true,
  tenantId: attr('string', {
    labelKey: 'access.authConfig.azureTenantId',
    helpTextKey: 'access.authConfig.azureTenantIdHelp',
  }),
  resource: attr('string', {
    helpTextKey: 'access.authConfig.azureResourceHelp',
  }),
  clientId: attr('string', {
    labelKey: 'access.authConfig.azureClientId',
    helpTextKey: 'access.authConfig.azureClientIdHelp',
  }),
  clientSecret: attr('string', {
    helpTextKey: 'access.authConfig.azureClientSecretHelp',
  }),

  googleCertsEndpoint: attr('string'),

  fieldGroups: computed('newFields', function () {
    let groups = [{ default: ['tenantId', 'resource'] }, { 'Azure Options': ['clientId', 'clientSecret'] }];
    if (this.newFields) {
      groups = combineFieldGroups(groups, this.newFields, []);
    }

    return translateModelFieldGroups(fieldToAttrs(this, groups), this.intl);
  }),
});
