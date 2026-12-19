/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: MPL-2.0
 */

import Model, { attr } from '@ember-data/model';
import { service } from '@ember/service';
import { withExpandedAttributes } from 'vault/decorators/model-expanded-attributes';

@withExpandedAttributes()
export default class PkiTidyModel extends Model {
  // the backend mount is the model id, only one pki/tidy model will ever persist (the auto-tidy config)
  @service version;

  @attr({
    labelKey: 'pki.fields.tidyAcmeEnabled',
    labelDisabledKey: 'pki.labelsDisabled.tidyAcmeDisabled',
    mapToBoolean: 'tidyAcme',
    helperTextDisabledKey: 'pki.helperText.acmeAccountSafetyBufferDisabled',
    helperTextEnabledKey: 'pki.helperText.acmeAccountSafetyBufferEnabled',
    detailsLabelKey: 'pki.detailsFields.acmeAccountSafetyBuffer',
    formatTtl: true,
  })
  acmeAccountSafetyBuffer;

  @attr('boolean', {
    labelKey: 'pki.fields.tidyAcme',
    defaultValue: false,
  })
  tidyAcme;

  @attr('boolean', {
    labelKey: 'pki.fields.automaticTidyEnabled',
    defaultValue: false,
  })
  enabled; // auto-tidy only

  @attr({
    labelKey: 'pki.fields.automaticTidyEnabled',
    labelDisabledKey: 'pki.labelsDisabled.automaticTidyDisabled',
    mapToBoolean: 'enabled',
    helperTextEnabledKey: 'pki.helperText.intervalDurationEnabled',
    helperTextDisabledKey: 'pki.helperText.intervalDurationDisabled',
    detailsLabelKey: 'pki.detailsFields.automaticTidyDuration',
    formatTtl: true,
  })
  intervalDuration; // auto-tidy only

  @attr('string', {
    editType: 'ttl',
    helperTextEnabledKey: 'pki.helperText.issuerSafetyBuffer',
    hideToggle: true,
    formatTtl: true,
  })
  issuerSafetyBuffer;

  @attr('string', {
    editType: 'ttl',
    helperTextEnabledKey: 'pki.helperText.pauseDuration',
    hideToggle: true,
    formatTtl: true,
  })
  pauseDuration;

  @attr('string', {
    editType: 'ttl',
    helperTextEnabledKey: 'pki.helperText.safetyBuffer',
    hideToggle: true,
    formatTtl: true,
  })
  safetyBuffer;

  @attr('boolean', { labelKey: 'pki.fields.tidyCertificateStore' })
  tidyCertStore;

  @attr('boolean', {
    subTextKey: 'pki.subText.tidyExpiredIssuers',
  })
  tidyExpiredIssuers;

  @attr('boolean', {
    labelKey: 'pki.fields.tidyLegacyCaBundle',
    subTextKey: 'pki.subText.tidyMoveLegacyCaBundle',
  })
  tidyMoveLegacyCaBundle;

  @attr('boolean', {
    labelKey: 'pki.fields.tidyRevokedCertIssuerAssociations',
  })
  tidyRevokedCertIssuerAssociations;

  @attr('boolean', {
    labelKey: 'pki.fields.tidyRevokedCertificates',
    subTextKey: 'pki.subText.tidyRevokedCerts',
  })
  tidyRevokedCerts;

  get useOpenAPI() {
    return true;
  }

  getHelpUrl(backend) {
    return `/v1/${backend}/config/auto-tidy?help=1`;
  }

  get allGroups() {
    const groups = [{ autoTidy: ['enabled', 'intervalDuration'] }, ...this.sharedFields];
    return this._expandGroups(groups);
  }

  // shared between auto and manual tidy operations
  get sharedFields() {
    const groups = [
      {
        'Universal operations': [
          'tidyCertStore',
          'tidyRevokedCerts',
          'tidyRevokedCertIssuerAssociations',
          'safetyBuffer',
          'pauseDuration',
        ],
      },
      {
        'ACME operations': ['tidyAcme', 'acmeAccountSafetyBuffer'],
      },
      {
        'Issuer operations': ['tidyExpiredIssuers', 'tidyMoveLegacyCaBundle', 'issuerSafetyBuffer'],
      },
    ];
    return groups;
  }

  get formFieldGroups() {
    return this._expandGroups(this.sharedFields);
  }
}
