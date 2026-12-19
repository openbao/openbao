import Helper from '@ember/component/helper';
import { inject as service } from '@ember/service';

/**
 * Translates a PKI form field group name while keeping the English group name
 * as the internal identifier used by templates and model properties.
 */
const GROUP_KEYS = {
  'Domain handling': 'domainHandling',
  'Key parameters': 'keyParameters',
  'Key usage': 'keyUsage',
  'Policy identifiers': 'policyIdentifiers',
  'Subject Alternative Name (SAN) Options': 'subjectAlternativeNameSanOptions',
  'Additional subject fields': 'additionalSubjectFields',
  'Signing options': 'signingOptions',
  'Issuer URLs': 'issuerUrls',
  'Universal operations': 'universalOperations',
  'ACME operations': 'acmeOperations',
  'Issuer operations': 'issuerOperations',
  'Certificate Revocation List (CRL)': 'certificateRevocationListCrl',
  'Online Certificate Status Protocol (OCSP)': 'onlineCertificateStatusProtocolOcsp',
};

export default class PkiGroupLabelHelper extends Helper {
  @service intl;

  compute([group]) {
    if (!group) return group;

    const key = GROUP_KEYS[group];
    return key ? this.intl.t(`pki.groups.${key}`) : group;
  }
}
