/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: MPL-2.0
 */

import Controller from '@ember/controller';
import { action } from '@ember/object';
import { inject as service } from '@ember/service';
import { task } from 'ember-concurrency';
import { waitFor } from '@ember/test-waiters';
import transitionToSafe from 'vault/utils/transition-to-safe';

export default class OidcKeyDetailsController extends Controller {
  @service store;
  @service router;
  @service flashMessages;
  @service intl;

  @task
  @waitFor
  *rotateKey() {
    const adapter = this.store.adapterFor('oidc/key');
    yield adapter
      .rotate(this.model.name, this.model.verificationTtl)
      .then(() => {
        this.flashMessages.success(this.intl.t('oidc.messages.keyRotated', { name: this.model.name }));
      })
      .catch((e) => {
        this.flashMessages.danger(e.errors);
      });
  }
  @action
  async delete() {
    try {
      await this.model.destroyRecord();
      this.flashMessages.success(this.intl.t('oidc.keyDeleted'));
      transitionToSafe(this.router, 'vault.cluster.access.oidc.keys');
    } catch (error) {
      this.model.rollbackAttributes();
      const message = error.errors ? error.errors.join('. ') : error.message;
      this.flashMessages.danger(message);
    }
  }
}
