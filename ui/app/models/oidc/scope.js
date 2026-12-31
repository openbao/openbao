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
  ],
};

@withModelValidations(validations)
export default class OidcScopeModel extends Model {
  @service intl;

  @attr('string', { labelKey: 'oidc.fields.name', editDisabled: true }) name;
  @attr('string', { labelKey: 'oidc.fields.description', editType: 'textarea' }) description;
  @attr('string', { labelKey: 'oidc.fields.jsonTemplate', editType: 'json', mode: 'ruby' }) template;

  // TODO refactor when field-to-attrs is refactored as decorator
  _attributeMeta = null; // cache initial result of expandAttributeMeta in getter and return
  get formFields() {
    if (!this._attributeMeta) {
      this._attributeMeta = expandAttributeMeta(this, ['name', 'description', 'template']);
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

  @lazyCapabilities(apiPath`identity/oidc/scope/${'name'}`, 'name') scopePath;
  get canRead() {
    return this.scopePath.get('canRead');
  }
  get canEdit() {
    return this.scopePath.get('canUpdate');
  }
  get canDelete() {
    return this.scopePath.get('canDelete');
  }
}
