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
export default class OidcKeyModel extends Model {
  @service intl;

  @attr('string', { labelKey: 'oidc.fields.name', editDisabled: true }) name;
  @attr('string', {
    labelKey: 'oidc.fields.algorithm',
    defaultValue: 'RS256',
    possibleValues: ['RS256', 'RS384', 'RS512', 'ES256', 'ES384', 'ES512', 'EdDSA'],
  })
  algorithm;

  @attr({ labelKey: 'oidc.fields.rotationPeriod', editType: 'ttl', defaultValue: '24h' }) rotationPeriod;
  @attr({ labelKey: 'oidc.fields.verificationTtl', editType: 'ttl', defaultValue: '24h' }) verificationTtl;
  @attr('array', { labelKey: 'oidc.fields.allowedApplications' }) allowedClientIds; // no editType because does not use form-field component

  // TODO refactor when field-to-attrs is refactored as decorator
  _attributeMeta = null; // cache initial result of expandAttributeMeta in getter and return
  get formFields() {
    if (!this._attributeMeta) {
      this._attributeMeta = expandAttributeMeta(this, [
        'name',
        'algorithm',
        'rotationPeriod',
        'verificationTtl',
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

  @lazyCapabilities(apiPath`identity/oidc/key/${'name'}`, 'name') keyPath;
  @lazyCapabilities(apiPath`identity/oidc/key/${'name'}/rotate`, 'name') rotatePath;
  get canRead() {
    return this.keyPath.get('canRead');
  }
  get canEdit() {
    return this.keyPath.get('canUpdate');
  }
  get canRotate() {
    return this.rotatePath.get('canUpdate');
  }
  get canDelete() {
    return this.keyPath.get('canDelete');
  }
}
