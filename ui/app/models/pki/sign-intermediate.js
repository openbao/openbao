/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: MPL-2.0
 */

import { attr } from '@ember-data/model';
import { service } from '@ember/service';
import { withFormFields } from 'vault/decorators/model-form-fields';
import { withModelValidations } from 'vault/decorators/model-validations';
import PkiCertificateBaseModel from './certificate/base';

const validations = {
  csr: [{ type: 'presence', message: (model) => model.intl.t('pki.validation.csrRequired') }],
};
@withModelValidations(validations)
@withFormFields([
  'csr',
  'useCsrValues',
  'commonName',
  'excludeCnFromSans',
  'customTtl',
  'notBeforeDuration',
  'format',
  'permittedDnsDomains',
  'maxPathLength',
])
export default class PkiSignIntermediateModel extends PkiCertificateBaseModel {
  @service intl;

  getHelpUrl(backend) {
    return `/v1/${backend}/issuer/example/sign-intermediate?help=1`;
  }

  @attr issuerRef;

  @attr('string', {
    labelKey: 'pki.fields.csr',
    editType: 'textarea',
    subTextKey: 'pki.subText.csr',
  })
  csr;

  @attr('boolean', {
    labelKey: 'pki.fields.useCsrValues',
    subTextKey: 'pki.subText.useCsrValues',
    docLink: '/api-docs/secret/pki#use_csr_values',
  })
  useCsrValues;

  @attr({
    labelKey: 'pki.fields.backdateValidity',
    detailsLabelKey: 'pki.detailsFields.issuedCertificateBackdating',
    helperTextDisabledKey: 'pki.helperText.notBeforeDurationDisabled',
    helperTextEnabledKey: 'pki.helperText.notBeforeDurationEnabled',
    editType: 'ttl',
    defaultValue: '30s',
  })
  notBeforeDuration;

  @attr({
    labelKey: 'pki.fields.permittedDnsDomains',
    subTextKey: 'pki.subText.permittedDnsDomains',
  })
  permittedDnsDomains;

  @attr({
    subTextKey: 'pki.subText.maxPathLength',
    defaultValue: '-1',
  })
  maxPathLength;

  /* Signing Options overrides */
  @attr({
    labelKey: 'pki.fields.usePss',
    subTextKey: 'pki.subText.usePss',
  })
  usePss;

  @attr({
    labelKey: 'pki.fields.subjectKeyIdentifier',
    subTextKey: 'pki.subText.skid',
  })
  skid;

  @attr({
    possibleValues: ['0', '256', '384', '512'],
  })
  signatureBits;

  /* Additional subject  overrides */
  @attr('string', {
    subTextKey: 'pki.subText.subjectSerialNumber',
  })
  subjectSerialNumber;
}
