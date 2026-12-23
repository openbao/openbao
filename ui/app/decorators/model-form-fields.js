/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: MPL-2.0
 */

import { getOwner } from '@ember/owner';
import fieldToAttrs, { expandAttributeMeta } from 'vault/utils/field-to-attrs';
import { translateModelFields, translateModelFieldGroups } from 'vault/utils/translate-model-fields';
import Model from '@ember-data/model';

/**
 * sets formFields and/or formFieldGroups properties on model class based on attr options
 *
 * propertyNames must be an array of brace expansion supported strings that represent model attr names
 * groupPropertyNames must be an array of objects where the keys represent the group names and the values are propertyNames
 *
 * reference the field-to-attrs util for more information on expected format for fields and groups
 */

export function withFormFields(propertyNames, groupPropertyNames) {
  return function decorator(SuperClass) {
    if (!Object.prototype.isPrototypeOf.call(Model, SuperClass)) {
      // eslint-disable-next-line
      console.error(
        'withFormFields decorator must be used on instance of ember-data Model class. Decorator not applied to returned class'
      );
      return SuperClass;
    }
    return class ModelFormFields extends SuperClass {
      constructor() {
        super(...arguments);
        if (propertyNames) {
          this._formFields = expandAttributeMeta(this, propertyNames);
        }
        if (groupPropertyNames) {
          this._formFieldGroups = fieldToAttrs(this, groupPropertyNames);
        }

        const schemas = getOwner(this).lookup('service:store').getSchemaDefinitionService();
        const attrs = schemas.attributesDefinitionFor({ type: this.constructor.modelName });
        this._allFields = expandAttributeMeta(this, Object.keys(attrs));
      }

      get _intl() {
        return getOwner(this).lookup('service:intl');
      }

      get formFields() {
        return translateModelFields(this._formFields, this._intl);
      }

      get formFieldGroups() {
        return translateModelFieldGroups(this._formFieldGroups, this._intl);
      }

      get allFields() {
        return translateModelFields(this._allFields, this._intl);
      }
    };
  };
}
