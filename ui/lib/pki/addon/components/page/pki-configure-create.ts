/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: MPL-2.0
 */

import Component from '@glimmer/component';
import { inject as service } from '@ember/service';
import { tracked } from '@glimmer/tracking';
import type Store from '@ember-data/store';
import type Router from '@ember/routing/router';
import type FlashMessageService from 'vault/services/flash-messages';
import type IntlService from 'ember-intl/services/intl';
import type PkiActionModel from 'vault/models/pki/action';
import type { Breadcrumb } from 'vault/vault/app-types';

interface Args {
  config: PkiActionModel;
  onCancel: CallableFunction;
  breadcrumbs: Breadcrumb;
}

/**
 * @module PkiConfigureCreate
 * Page::PkiConfigureCreate component is used to configure a PKI engine mount.
 * The component shows three options for configuration and which form
 * is shown. The sub-forms rendered handle rendering the form itself
 * and form submission and cancel actions.
 */
export default class PkiConfigureCreate extends Component<Args> {
  @service declare readonly store: Store;
  @service declare readonly 'host-router': Router;
  @service declare readonly flashMessages: FlashMessageService;
  @service declare readonly intl: IntlService;

  @tracked title = '';

  constructor(owner: unknown, args: Args) {
    super(owner, args);
    this.title = this.intl.t('pki.titles.configurePki');
  }

  get configTypes() {
    return [
      {
        key: 'import',
        icon: 'download',
        label: this.intl.t('pki.form.importCa'),
        description: this.intl.t('pki.form.importCaDescription'),
      },
      {
        key: 'generate-root',
        icon: 'file-plus',
        label: this.intl.t('pki.form.generateRoot'),
        description: this.intl.t('pki.form.generateRootDescription'),
      },
      {
        key: 'generate-csr',
        icon: 'files',
        label: this.intl.t('pki.form.generateIntermediateCsr'),
        description: this.intl.t('pki.form.generateIntermediateCsrDescription'),
      },
    ];
  }
}
