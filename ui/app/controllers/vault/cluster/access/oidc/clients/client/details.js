/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: MPL-2.0
 */

import Controller from '@ember/controller';
import { action } from '@ember/object';
import { inject as service } from '@ember/service';
import transitionToSafe from 'vault/utils/transition-to-safe';

export default class OidcClientDetailsController extends Controller {
  @service router;
  @service flashMessages;
  @service intl;

  @action
  async delete() {
    try {
      await this.model.destroyRecord();
      this.flashMessages.success(this.intl.t('oidc.clientDeleted'));
      transitionToSafe(this.router, 'vault.cluster.access.oidc.clients');
    } catch (error) {
      this.model.rollbackAttributes();
      const message = error.errors ? error.errors.join('. ') : error.message;
      this.flashMessages.danger(message);
    }
  }
}
