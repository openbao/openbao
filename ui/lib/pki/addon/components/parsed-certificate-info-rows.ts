import Component from '@glimmer/component';
import { service } from '@ember/service';
import { parsedParameterKeys } from 'vault/utils/parse-pki-cert-oids';
import type { ParsedCertificateData } from 'vault/vault/utils/parse-pki-cert';
import type IntlService from 'ember-intl/services/intl';

/**
 * @module ParsedCertificateInfoRowsComponent
 * Renders attributes parsed from a PKI certificate (provided from parse-pki-cert util). It will only render rows for
 * defined values that match `parsedParameterKeys` imported from the helper. It never renders common_name, even though
 * the value is returned from the parse cert util, because `common_name` is important to PKI and we render it at the top.
 *
 * @example ```js
 * <ParsedCertificateInfoRows @model={{@model.parsedCertificate}} />
 * ```
 *
 * @param {object} model - object of parsed attributes from parse-pki-cert util
 */

interface AttrOptions {
  [key: string]: {
    label?: string;
    formatDate?: string;
  };
}

interface Args {
  model: ParsedCertificateData;
}

export default class ParsedCertificateInfoRowsComponent extends Component<Args> {
  @service declare readonly intl: IntlService;
  get possibleFields() {
    // We show common name elsewhere on the details view, so no need to render it here
    const fieldKeys = parsedParameterKeys.filter((k) => k !== 'common_name');
    const attrsByKey: AttrOptions = {
      other_sans: { label: this.intl.t('pki.parsed.otherSans') },
      alt_names: { label: this.intl.t('pki.parsed.altNames') },
      uri_sans: { label: this.intl.t('pki.parsed.uriSans') },
      ip_sans: { label: this.intl.t('pki.parsed.ipSans') },
      permitted_dns_domains: { label: this.intl.t('pki.parsed.permittedDnsDomains') },
      exclude_cn_from_sans: { label: this.intl.t('pki.parsed.excludeCnFromSans') },
      use_pss: { label: this.intl.t('pki.parsed.usePss') },
      ttl: { label: this.intl.t('pki.parsed.ttl') },
      ou: { label: this.intl.t('pki.parsed.ou') },
      not_valid_after: { formatDate: 'MMM d yyyy HH:mm:ss a zzzz' },
      not_valid_before: { formatDate: 'MMM d yyyy HH:mm:ss a zzzz' },
    };

    return fieldKeys.map((key) => {
      return {
        key,
        ...attrsByKey[key],
      };
    });
  }
}
