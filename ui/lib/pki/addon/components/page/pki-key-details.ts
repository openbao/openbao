/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: MPL-2.0
 */

import Component from '@glimmer/component';
import { action } from '@ember/object';
import { inject as service } from '@ember/service';
import errorMessage from 'vault/utils/error-message';
import type RouterService from '@ember/routing/router-service';
import type FlashMessageService from 'vault/services/flash-messages';
import type IntlService from 'ember-intl/services/intl';
import type PkiKeyModel from 'vault/models/pki/key';
interface Args {
  key: PkiKeyModel;
}

export default class PkiKeyDetails extends Component<Args> {
  @service declare readonly 'host-router': RouterService;
  @service declare readonly flashMessages: FlashMessageService;
  @service declare readonly intl: IntlService;

  @action
  async deleteKey() {
    try {
      await this.args.key.destroyRecord();
      this.flashMessages.success(this.intl.t('pki.keyDeleted'));
      this['host-router'].transitionTo('vault.cluster.secrets.backend.pki.keys.index');
    } catch (error) {
      if (!this.args.key.isDestroyed && !this.args.key.isDestroying) {
        this.args.key.rollbackAttributes();
      }
      this.flashMessages.danger(errorMessage(error));
    }
  }
}
