/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: MPL-2.0
 */

import Component from '@glimmer/component';
import { inject as service } from '@ember/service';
import { action } from '@ember/object';
import { getOwner } from '@ember/application';
import errorMessage from 'vault/utils/error-message';

/**
 * @module Roles
 * RolesPage component is a child component to show list of roles
 *
 * @param {array} roles - array of roles
 * @param {boolean} promptConfig - whether or not to display config cta
 * @param {array} pageFilter - array of filtered roles
 * @param {array} breadcrumbs - breadcrumbs as an array of objects that contain label and route
 */
export default class RolesPageComponent extends Component {
  @service flashMessages;
  @service intl;

  get mountPoint() {
    return getOwner(this).mountPoint;
  }

  @action
  async onDelete(model) {
    try {
      const message = this.intl.t('engines.roleDeletedMessage', { name: model.name });
      await model.destroyRecord();
      const idx = this.args.roles.indexOf(model);
      if (idx !== -1) {
        this.args.roles.splice(idx, 1);
      }
      this.flashMessages.success(message);
    } catch (error) {
      const message = errorMessage(error, this.intl.t('engines.kubernetesUi.deleteRoleError'));
      this.flashMessages.danger(message);
    }
  }
}
