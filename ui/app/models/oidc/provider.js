/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: MPL-2.0
 */

import Model, { attr } from '@ember-data/model';
import { inject as service } from '@ember/service';
import lazyCapabilities, { apiPath } from 'vault/macros/lazy-capabilities';
import { expandAttributeMeta } from 'vault/utils/field-to-attrs';
import { withModelValidations } from 'vault/decorators/model-validations';

const validations = {
  name: [
    {
      type: 'presence',
      message: (model) => model.intl.t('oidc.validation.nameRequired'),
    },
    {
      type: 'containsWhiteSpace',
      message: (model) => model.intl.t('oidc.validation.nameNoWhitespace'),
    },
  ],
};

@withModelValidations(validations)
export default class OidcProviderModel extends Model {
  @service intl;

  @attr('string', { labelKey: 'oidc.fields.name', editDisabled: true }) name;
  @attr('string', {
    subTextKey: 'oidc.fields.issuerSubText',
    placeholderTextKey: 'oidc.fields.issuerPlaceholder',
    docLink: '/api-docs/secret/identity/oidc-provider#create-or-update-a-provider',
    helpTextKey: 'oidc.fields.issuerHelp',
  })
  issuer;

  @attr('array', {
    labelKey: 'oidc.fields.supportedScopes',
    subTextKey: 'oidc.fields.supportedScopesSubText',
    editType: 'searchSelect',
    models: ['oidc/scope'],
    fallbackComponent: 'string-list',
    onlyAllowExisting: true,
  })
  scopesSupported;

  @attr('array', { labelKey: 'oidc.fields.allowedApplications' }) allowedClientIds; // no editType because does not use form-field component

  // TODO refactor when field-to-attrs is refactored as decorator
  _attributeMeta = null; // cache initial result of expandAttributeMeta in getter and return
  get formFields() {
    if (!this._attributeMeta) {
      this._attributeMeta = expandAttributeMeta(this, [
        'name',
        'issuer',
        'scopesSupported',
        'authorizationCode',
        'clientCredentials',
      ]);
    }
    return this.translateFields(this._attributeMeta);
  }

  translateFields(fields) {
    return fields.map((attr) => {
      const { labelKey, subTextKey, helpTextKey, placeholderTextKey, helperTextKey } = attr.options || {};
      if (!labelKey && !subTextKey && !helpTextKey && !placeholderTextKey && !helperTextKey) {
        return attr;
      }
      return {
        ...attr,
        options: {
          ...attr.options,
          label: labelKey ? this.intl.t(labelKey) : attr.options.label,
          subText: subTextKey ? this.intl.t(subTextKey) : attr.options.subText,
          helpText: helpTextKey ? this.intl.t(helpTextKey) : attr.options.helpText,
          placeholderText: placeholderTextKey
            ? this.intl.t(placeholderTextKey)
            : attr.options.placeholderText,
          helperTextEnabled: helperTextKey ? this.intl.t(helperTextKey) : attr.options.helperTextEnabled,
        },
      };
    });
  }

  @lazyCapabilities(apiPath`identity/oidc/provider/${'name'}`, 'name') providerPath;
  get canRead() {
    return this.providerPath.get('canRead');
  }
  get canEdit() {
    return this.providerPath.get('canUpdate');
  }
  get canDelete() {
    return this.providerPath.get('canDelete');
  }
}
