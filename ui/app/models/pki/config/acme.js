/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: MPL-2.0
 */

import Model, { attr } from '@ember-data/model';
import { withFormFields } from 'vault/decorators/model-form-fields';
import lazyCapabilities, { apiPath } from 'vault/macros/lazy-capabilities';

@withFormFields()
export default class PkiConfigAcmeModel extends Model {
  // This model uses the backend value as the model ID
  get useOpenAPI() {
    return true;
  }

  getHelpUrl(backendPath) {
    return `/v1/${backendPath}/config/acme?help=1`;
  }

  // attrs order in the form is determined by order here

  @attr('boolean', {
    labelKey: 'pki.fields.acmeEnabled',
    subTextKey: 'pki.subText.acmeEnabled',
  })
  enabled;

  @attr('string', {
    subTextKey: 'pki.subText.defaultDirectoryPolicy',
  })
  defaultDirectoryPolicy;

  @attr('array', {
    editType: 'stringArray',
    subTextKey: 'pki.subText.allowedRoles',
  })
  allowedRoles;

  @attr('boolean', {
    labelKey: 'pki.fields.allowRoleExtKeyUsage',
    subTextKey: 'pki.subText.allowRoleExtKeyUsage',
  })
  allowRoleExtKeyUsage;

  @attr('array', {
    editType: 'stringArray',
    subTextKey: 'pki.subText.allowedIssuers',
  })
  allowedIssuers;

  @attr('string', {
    labelKey: 'pki.fields.eabPolicy',
    possibleValues: ['not-required', 'new-account-required', 'always-required'],
  })
  eabPolicy;

  @attr('string', {
    labelKey: 'pki.fields.dnsResolver',
    subTextKey: 'pki.subText.dnsResolver',
  })
  dnsResolver;

  @lazyCapabilities(apiPath`${'id'}/config/acme`, 'id')
  acmePath;

  get canSet() {
    return this.acmePath.get('canUpdate') !== false;
  }
}
