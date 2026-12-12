/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: MPL-2.0
 */

import Component from '@glimmer/component';
import { inject as service } from '@ember/service';
import { action } from '@ember/object';
import { tracked } from '@glimmer/tracking';
import errorMessage from 'vault/utils/error-message';
import type RouterService from '@ember/routing/router-service';
import type FlashMessageService from 'vault/services/flash-messages';
import type IntlService from 'ember-intl/services/intl';
import type Store from '@ember-data/store';
import type VersionService from 'vault/services/version';

interface Args {
  backend: string;
}

export default class PkiConfigurationDetails extends Component<Args> {
  @service declare readonly store: Store;
  @service declare readonly 'host-router': RouterService;
  @service declare readonly flashMessages: FlashMessageService;
  @service declare readonly intl: IntlService;
  @service declare readonly version: VersionService;
  @tracked showDeleteAllIssuers = false;

  @action
  async deleteAllIssuers() {
    try {
      const issuerAdapter = this.store.adapterFor('pki/issuer');
      await issuerAdapter.deleteAllIssuers(this.args.backend);
      this.flashMessages.success(this.intl.t('pki.messages.deleteAllIssuersSuccess'));
      this.showDeleteAllIssuers = false;
      this['host-router'].transitionTo('vault.cluster.secrets.backend.pki.configuration.index');
    } catch (error) {
      this.showDeleteAllIssuers = false;
      this.flashMessages.danger(errorMessage(error, this.intl.t('pki.errors.deleteAllIssuers')));
    }
  }
}
