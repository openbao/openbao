/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: MPL-2.0
 */

import Model, { attr } from '@ember-data/model';
import { service } from '@ember/service';
import lazyCapabilities, { apiPath } from 'vault/macros/lazy-capabilities';
import { withModelValidations } from 'vault/decorators/model-validations';
import { withFormFields } from 'vault/decorators/model-form-fields';

const validations = {
  name: [{ type: 'presence', message: (model) => model.intl.t('pki.validation.nameRequired') }],
};

const fieldGroups = [
  {
    default: [
      'name',
      'issuerRef',
      'customTtl',
      'notBeforeDuration',
      'maxTtl',
      'generateLease',
      'noStore',
      'addBasicConstraints',
    ],
  },
  {
    'Domain handling': [
      'allowedDomains',
      'allowedDomainsTemplate',
      'allowBareDomains',
      'allowSubdomains',
      'allowGlobDomains',
      'allowWildcardCertificates',
      'allowLocalhost', // default: true (returned true by OpenApi)
      'allowAnyName',
      'enforceHostnames', // default: true (returned true by OpenApi)
    ],
  },
  {
    'Key parameters': ['keyType', 'keyBits', 'signatureBits'],
  },
  {
    'Key usage': ['keyUsage', 'extKeyUsage', 'extKeyUsageOids'],
  },
  { 'Policy identifiers': ['policyIdentifiers'] },
  {
    'Subject Alternative Name (SAN) Options': [
      'allowIpSans',
      'allowedUriSans',
      'allowUriSansTemplate',
      'allowedOtherSans',
    ],
  },
  {
    'Additional subject fields': [
      'allowedUserIds',
      'allowedSerialNumbers',
      'requireCn',
      'useCsrCommonName',
      'useCsrSans',
      'ou',
      'organization',
      'country',
      'locality',
      'province',
      'streetAddress',
      'postalCode',
    ],
  },
];

@withFormFields(null, fieldGroups)
@withModelValidations(validations)
export default class PkiRoleModel extends Model {
  @service intl;

  get useOpenAPI() {
    // must be a getter so it can be accessed in path-help.js
    return true;
  }
  getHelpUrl(backend) {
    return `/v1/${backend}/roles/example?help=1`;
  }

  @attr('string', { readOnly: true }) backend;

  /* Overriding OpenApi default options */
  @attr('string', {
    labelKey: 'pki.fields.roleName',
    fieldValue: 'name',
    editDisabled: true,
  })
  name;

  @attr('string', {
    labelKey: 'pki.fields.issuerReference',
    detailsLabelKey: 'pki.detailsFields.issuer',
    defaultValue: 'default',
    subTextKey: `pki.subText.issuerRef`,
  })
  issuerRef;

  @attr({
    labelKey: 'pki.fields.notValidAfter',
    detailsLabelKey: 'pki.detailsFields.issuedCertificatesExpireAfter',
    subTextKey: 'pki.subText.notValidAfter',
    editType: 'yield',
  })
  customTtl;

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
    labelKey: 'pki.fields.maxTtl',
    helperTextDisabledKey: 'pki.helperText.maxTtlDisabled',
    editType: 'ttl',
    defaultShownKey: 'pki.defaults.systemDefault',
  })
  maxTtl;

  @attr('boolean', {
    labelKey: 'pki.fields.generateLeaseWithCertificate',
    subTextKey: 'pki.subText.generateLease',
    editType: 'boolean',
    docLink: '/api-docs/secret/pki#create-update-role',
  })
  generateLease;

  @attr('boolean', {
    labelKey: 'pki.fields.doNotStoreCertificates',
    detailsLabelKey: 'pki.detailsFields.storeInStorageBackend', // template reverses value
    subTextKey: 'pki.subText.noStore',
    editType: 'boolean',
    docLink: '/api-docs/secret/pki#create-update-role',
  })
  noStore;

  @attr('boolean', {
    labelKey: 'pki.fields.basicConstraintsValidForNonCa',
    detailsLabelKey: 'pki.detailsFields.addBasicConstraints',
    subTextKey: 'pki.subText.addBasicConstraintsRole',
    editType: 'boolean',
  })
  addBasicConstraints;
  /* End of overriding default options */

  /* Overriding OpenApi Domain handling options */
  @attr({
    labelKey: 'pki.fields.allowedDomains',
    subTextKey: 'pki.subText.allowedDomains',
    editType: 'stringArray',
  })
  allowedDomains;

  @attr('boolean', {
    labelKey: 'pki.fields.allowTemplatesInAllowedDomains',
  })
  allowedDomainsTemplate;
  /* End of overriding Domain handling options */

  /* Overriding OpenApi Key parameters options */
  @attr('string', {
    labelKey: 'pki.fields.keyType',
    possibleValues: ['rsa', 'ec', 'ed25519', 'mldsa', 'any'],
    defaultValue: 'rsa',
  })
  keyType;

  @attr('string', {
    labelKey: 'pki.fields.keyBits',
    defaultValue: '2048',
  })
  keyBits; // no possibleValues because options are dependent on selected key type

  @attr('string', {
    labelKey: 'pki.fields.signatureBits',
    subTextKey: `pki.subText.signatureBits`,
    defaultValue: '0',
    possibleValues: ['0', '256', '384', '512'],
  })
  signatureBits;
  /* End of overriding Key parameters options */

  /* Overriding API Policy identifier option */
  @attr({
    labelKey: 'pki.fields.policyIdentifiers',
    subTextKey: 'pki.subText.policyIdentifiers',
    editType: 'stringArray',
  })
  policyIdentifiers;
  /* End of overriding Policy identifier options */

  /* Overriding OpenApi SAN options */
  @attr('boolean', {
    labelKey: 'pki.fields.allowIpSans',
    subTextKey: 'pki.subText.allowIpSans',
    editType: 'boolean',
    defaultValue: true,
  })
  allowIpSans;

  @attr({
    labelKey: 'pki.fields.uriSubjectAlternativeNames',
    subTextKey: 'pki.subText.allowedUriSans',
    editType: 'stringArray',
    docLink: '/docs/concepts/policies',
  })
  allowedUriSans;

  @attr('boolean', {
    labelKey: 'pki.fields.allowUriSansTemplate',
    subTextKey: 'pki.subText.allowUriSansTemplate',
    editType: 'boolean',
    docLink: '/docs/concepts/policies',
  })
  allowUriSansTemplate;

  @attr({
    labelKey: 'pki.fields.otherSans',
    subTextKey: 'pki.subText.allowedOtherSans',
    editType: 'stringArray',
  })
  allowedOtherSans;
  /* End of overriding SAN options */

  /* Overriding OpenApi Additional subject field options */
  @attr({
    labelKey: 'pki.fields.allowedSerialNumbers',
    subTextKey: 'pki.subText.allowedSerialNumbers',
    editType: 'stringArray',
  })
  allowedSerialNumbers;

  @attr('boolean', {
    labelKey: 'pki.fields.requireCommonName',
    subTextKey: 'pki.subText.requireCn',
    defaultValue: true,
  })
  requireCn;

  @attr('boolean', {
    labelKey: 'pki.fields.useCsrCommonName',
    subTextKey: 'pki.subText.useCsrCommonName',
    defaultValue: true,
  })
  useCsrCommonName;

  @attr('boolean', {
    labelKey: 'pki.fields.useCsrSans',
    subTextKey: 'pki.subText.useCsrSans',
    defaultValue: true,
  })
  useCsrSans;

  @attr({
    labelKey: 'pki.fields.organizationUnitsOu',
    subTextKey: 'pki.subText.organizationalUnits',
    editType: 'stringArray',
  })
  ou;

  @attr('array', {
    defaultValue() {
      return ['DigitalSignature', 'KeyAgreement', 'KeyEncipherment'];
    },
    defaultShownKey: 'pki.defaults.none',
  })
  keyUsage;

  @attr('array', {
    defaultShownKey: 'pki.defaults.none',
  })
  extKeyUsage;

  @attr('array', {
    defaultShownKey: 'pki.defaults.none',
  })
  extKeyUsageOids;

  @attr({ editType: 'stringArray' }) allowedUserIds;
  @attr({ editType: 'stringArray' }) organization;
  @attr({ editType: 'stringArray' }) country;
  @attr({ editType: 'stringArray' }) locality;
  @attr({ editType: 'stringArray' }) province;
  @attr({ editType: 'stringArray' }) streetAddress;
  @attr({ editType: 'stringArray' }) postalCode;
  /* End of overriding Additional subject field options */

  /* CAPABILITIES
   * Default to show UI elements unless we know they can't access the given path
   */
  @lazyCapabilities(apiPath`${'backend'}/roles/${'id'}`, 'backend', 'id') updatePath;
  get canDelete() {
    return this.updatePath.get('isLoading') || this.updatePath.get('canCreate') !== false;
  }
  get canEdit() {
    return this.updatePath.get('isLoading') || this.updatePath.get('canUpdate') !== false;
  }
  get canRead() {
    return this.updatePath.get('isLoading') || this.updatePath.get('canRead') !== false;
  }

  @lazyCapabilities(apiPath`${'backend'}/issue/${'id'}`, 'backend', 'id') generatePath;
  get canGenerateCert() {
    return this.generatePath.get('isLoading') || this.generatePath.get('canUpdate') !== false;
  }
  @lazyCapabilities(apiPath`${'backend'}/sign/${'id'}`, 'backend', 'id') signPath;
  get canSign() {
    return this.signPath.get('isLoading') || this.signPath.get('canUpdate') !== false;
  }
  @lazyCapabilities(apiPath`${'backend'}/sign-verbatim/${'id'}`, 'backend', 'id') signVerbatimPath;
  get canSignVerbatim() {
    return this.signVerbatimPath.get('isLoading') || this.signVerbatimPath.get('canUpdate') !== false;
  }

  // Gets header/footer copy for specific toggle groups.
  get fieldGroupsInfo() {
    return {
      'Domain handling': {
        footer: {
          text: this.intl.t('pki.fieldGroupsInfo.domainHandling'),
          docText: this.intl.t('pki.fieldGroupsInfo.learnMore'),
          docLink: '/api-docs/secret/pki#allowed_domains',
        },
      },
      'Key parameters': {
        header: {
          text: this.intl.t('pki.fieldGroupsInfo.keyParameters'),
        },
      },
      'Subject Alternative Name (SAN) Options': {
        header: {
          text: this.intl.t('pki.fieldGroupsInfo.sanOptions'),
        },
      },
      'Additional subject fields': {
        header: {
          text: this.intl.t('pki.fieldGroupsInfo.additionalSubjectFields'),
        },
      },
    };
  }
}
