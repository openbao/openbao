/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: MPL-2.0
 */

import Model, { attr } from '@ember-data/model';
import { inject as service } from '@ember/service';
import { withExpandedAttributes } from 'vault/decorators/model-expanded-attributes';

@withExpandedAttributes()
export default class NamespaceModel extends Model {
  @service intl;

  @attr('string', {
    validationAttr: 'pathIsValid',
    labelKey: 'identity.namespaces.path',
  })
  path;

  get pathIsValid() {
    return this.path && this.path.match(/^[\w\d-.]+$/g);
  }

  get fields() {
    const field = this.allByKey['path'];
    return [
      {
        ...field,
        options: {
          ...(field.options || {}),
          invalidMessage: this.intl.t('identity.namespaces.pathInvalid'),
        },
      },
    ];
  }
}
