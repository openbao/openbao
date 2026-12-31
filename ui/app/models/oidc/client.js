/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: MPL-2.0
 */

import Model, { attr } from '@ember-data/model';
import { inject as service } from '@ember/service';
import lazyCapabilities, { apiPath } from 'vault/macros/lazy-capabilities';
import { expandAttributeMeta } from 'vault/utils/field-to-attrs';
import fieldToAttrs from 'vault/utils/field-to-attrs';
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
  key: [
    {
      type: 'presence',
      message: (model) => model.intl.t('oidc.validation.keyRequired'),
    },
  ],
};

@withModelValidations(validations)
export default class OidcClientModel extends Model {
  @service intl;

  @attr('string', { labelKey: 'oidc.fields.applicationName', editDisabled: true }) name;
  @attr('string', {
    labelKey: 'oidc.fields.type',
    subTextKey: 'oidc.fields.clientTypeSubText',
    editType: 'radio',
    editDisabled: true,
    defaultValue: 'confidential',
    possibleValues: ['confidential', 'public'],
  })
  clientType;

  @attr('array', {
    labelKey: 'oidc.fields.redirectUris',
    subTextKey: 'oidc.fields.redirectUrisSubText',
    editType: 'stringArray',
  })
  redirectUris;

  // >> MORE OPTIONS TOGGLE <<

  @attr('string', {
    labelKey: 'oidc.fields.signingKey',
    subTextKey: 'oidc.fields.signingKeySubText',
    editType: 'searchSelect',
    editDisabled: true,
    onlyAllowExisting: true,
    defaultValue() {
      return ['default'];
    },
    fallbackComponent: 'input-search',
    selectLimit: 1,
    models: ['oidc/key'],
  })
  key;
  @attr({
    labelKey: 'oidc.fields.accessTokenTtl',
    editType: 'ttl',
    defaultValue: '24h',
  })
  accessTokenTtl;

  @attr({
    labelKey: 'oidc.fields.idTokenTtl',
    editType: 'ttl',
    defaultValue: '24h',
  })
  idTokenTtl;

  @attr('boolean', {
    defaultValue: true,
    labelKey: 'oidc.fields.allowAuthorizationCode',
  })
  authorizationCode;

  @attr('boolean', {
    defaultValue: false,
    labelKey: 'oidc.fields.allowClientCredentials',
  })
  clientCredentials;

  // >> END MORE OPTIONS TOGGLE <<

  @attr('array', { labelKey: 'oidc.forms.assignAccess' }) assignments; // no editType because does not use form-field component
  @attr('string', { labelKey: 'oidc.fields.clientId' }) clientId;
  @attr('string') clientSecret;

  // TODO refactor when field-to-attrs util is refactored as decorator
  _attributeMeta = null; // cache initial result of expandAttributeMeta in getter and return
  get formFields() {
    if (!this._attributeMeta) {
      this._attributeMeta = expandAttributeMeta(this, ['name', 'clientType', 'redirectUris']);
    }
    return this.translateFields(this._attributeMeta);
  }

  // more options fields
  get fieldGroups() {
    const fieldGroups = fieldToAttrs(this, [{ 'More options': ['key', 'idTokenTtl', 'accessTokenTtl'] }]);
    return fieldGroups.map((fieldGroup) => {
      return Object.fromEntries(
        Object.entries(fieldGroup).map(([group, fields]) => [group, this.translateFields(fields)])
      );
    });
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

  // CAPABILITIES //
  @lazyCapabilities(apiPath`identity/oidc/client/${'name'}`, 'name') clientPath;
  get canRead() {
    return this.clientPath.get('canRead');
  }
  get canEdit() {
    return this.clientPath.get('canUpdate');
  }
  get canDelete() {
    return this.clientPath.get('canDelete');
  }
}
