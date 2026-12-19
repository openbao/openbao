/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: MPL-2.0
 */

import Model, { attr } from '@ember-data/model';
import { assert } from '@ember/debug';
import { service } from '@ember/service';
import { withFormFields } from 'vault/decorators/model-form-fields';
import lazyCapabilities, { apiPath } from 'vault/macros/lazy-capabilities';

/**
 * There are many actions that involve certificates in PKI world.
 * The base certificate model contains shared attributes that make up a certificate's content.
 * Other models under pki/certificate will extend this model and include additional attributes
 * and associated adapter methods for performing various generation and signing actions.
 * This model also displays leaf certs and their parsed attributes (which exist as an object in
 * the attribute `parsedCertificate`)
 */

// also displays parsedCertificate values in the template
const certDisplayFields = ['certificate', 'commonName', 'revocationTime', 'serialNumber'];

@withFormFields(certDisplayFields)
export default class PkiCertificateBaseModel extends Model {
  @service secretMountPath;

  get useOpenAPI() {
    return true;
  }
  get backend() {
    return this.secretMountPath.currentPath;
  }
  getHelpUrl() {
    assert('You must provide a helpUrl for OpenAPI', true);
  }

  // The attributes parsed from parse-pki-cert util live here
  @attr parsedCertificate;

  @attr('string') commonName;
  @attr({
    labelKey: 'pki.fields.notValidAfter',
    detailsLabelKey: 'pki.detailsFields.issuedCertificatesExpireAfter',
    subTextKey: 'pki.subText.notValidAfter',
    editType: 'yield',
  })
  customTtl; // sets ttl and notAfter via one input <PkiNotValidAfterForm>

  @attr('boolean', {
    labelKey: 'pki.fields.excludeCommonNameFromSans',
    subTextKey: 'pki.subText.excludeCnFromSans',
    defaultValue: false,
  })
  excludeCnFromSans;

  @attr('string', {
    labelKey: 'pki.fields.subjectAlternativeNames',
    subTextKey: 'pki.subText.altNames',
    editType: 'stringArray',
  })
  altNames;

  // SANs below are editType: stringArray from openApi
  @attr('string', {
    labelKey: 'pki.fields.ipSubjectAlternativeNames',
    subTextKey: 'pki.subText.ipSans',
  })
  ipSans;

  @attr('string', {
    labelKey: 'pki.fields.uriSubjectAlternativeNames',
    subTextKey: 'pki.subText.uriSans',
  })
  uriSans;

  @attr('string', {
    subTextKey: 'pki.subText.otherSans',
  })
  otherSans;

  // Attrs that come back from API POST request
  @attr({ labelKey: 'pki.fields.caChain', masked: true }) caChain;
  @attr('string', { masked: true }) certificate;
  @attr('number') expiration;
  @attr('string', { labelKey: 'pki.fields.issuingCa', masked: true }) issuingCa;
  @attr('string', { masked: true }) privateKey; // only returned for type=exported and /issue
  @attr('string') privateKeyType; // only returned for type=exported and /issue
  @attr('number', { formatDate: true }) revocationTime;
  @attr('string') serialNumber;

  @lazyCapabilities(apiPath`${'backend'}/revoke`, 'backend') revokePath;
  get canRevoke() {
    return this.revokePath.get('isLoading') || this.revokePath.get('canCreate') !== false;
  }
}
