/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: MPL-2.0
 */

import Model, { attr } from '@ember-data/model';
import { withFormFields } from 'vault/decorators/model-form-fields';
import lazyCapabilities, { apiPath } from 'vault/macros/lazy-capabilities';

@withFormFields()
export default class PkiConfigUrlsModel extends Model {
  // This model uses the backend value as the model ID
  get useOpenAPI() {
    return true;
  }
  getHelpUrl(backendPath) {
    return `/v1/${backendPath}/config/urls?help=1`;
  }

  @attr({
    labelKey: 'pki.fields.issuingCertificates',
    subTextKey: 'pki.subText.issuingCertificates',
    showHelpText: false,
    editType: 'stringArray',
  })
  issuingCertificates;

  @attr({
    labelKey: 'pki.fields.crlDistributionPoints',
    subTextKey: 'pki.subText.crlDistributionPoints',
    showHelpText: false,
    editType: 'stringArray',
  })
  crlDistributionPoints;

  @attr({
    labelKey: 'pki.fields.ocspServers',
    subTextKey: 'pki.subText.ocspServers',
    showHelpText: false,
    editType: 'stringArray',
  })
  ocspServers;

  @lazyCapabilities(apiPath`${'id'}/config/urls`, 'id') urlsPath;

  get canSet() {
    return this.urlsPath.get('canUpdate') !== false;
  }
}
