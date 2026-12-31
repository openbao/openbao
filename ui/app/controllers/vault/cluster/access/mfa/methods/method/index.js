/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: MPL-2.0
 */

import Controller from '@ember/controller';
import { inject as service } from '@ember/service';
import transitionToSafe from 'vault/utils/transition-to-safe';
import { action } from '@ember/object';

export default class MfaMethodController extends Controller {
  @service router;
  @service flashMessages;
  @service intl;

  queryParams = ['tab'];
  tab = 'config';

  @action
  async deleteMethod() {
    try {
      await this.model.method.destroyRecord();
      this.flashMessages.success(this.intl.t('mfa.methodDeleted'));
      transitionToSafe(this.router, 'vault.cluster.access.mfa.methods');
    } catch {
      this.flashMessages.danger(this.intl.t('mfa.deleteMethodError'));
    }
  }
}
