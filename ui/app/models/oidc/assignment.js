/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: MPL-2.0
 */

import Model, { attr } from '@ember-data/model';
import { inject as service } from '@ember/service';
import lazyCapabilities, { apiPath } from 'vault/macros/lazy-capabilities';
import { withModelValidations } from 'vault/decorators/model-validations';
import { isPresent } from '@ember/utils';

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
  targets: [
    {
      validator(model) {
        return isPresent(model.entityIds) || isPresent(model.groupIds);
      },
      message: (model) => model.intl.t('oidc.validation.targetRequired'),
    },
  ],
};

@withModelValidations(validations)
export default class OidcAssignmentModel extends Model {
  @service intl;

  @attr('string') name;
  @attr('array') entityIds;
  @attr('array') groupIds;

  // CAPABILITIES
  @lazyCapabilities(apiPath`identity/oidc/assignment/${'name'}`, 'name') assignmentPath;
  get canRead() {
    return this.assignmentPath.get('canRead');
  }
  get canEdit() {
    return this.assignmentPath.get('canUpdate');
  }
  get canDelete() {
    return this.assignmentPath.get('canDelete');
  }
}
