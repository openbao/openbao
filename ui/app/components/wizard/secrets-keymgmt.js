/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: MPL-2.0
 */

import Component from '@glimmer/component';
import { inject as service } from '@ember/service';

export default class WizardSecretsKeymgmtComponent extends Component {
  @service intl;

  get headerText() {
    return {
      provider: this.intl.t('secrets.wizard.keymgmt.providerHeader'),
      displayProvider: this.intl.t('secrets.wizard.keymgmt.displayProviderHeader'),
      distribute: this.intl.t('secrets.wizard.keymgmt.distributeHeader'),
    }[this.args.featureState];
  }

  get body() {
    return {
      provider: this.intl.t('secrets.wizard.keymgmt.providerBody'),
      displayProvider: this.intl.t('secrets.wizard.keymgmt.displayProviderBody'),
      distribute: this.intl.t('secrets.wizard.keymgmt.distributeBody'),
    }[this.args.featureState];
  }

  get instructions() {
    return {
      provider: this.intl.t('secrets.wizard.keymgmt.providerInstructions'),
      displayProvider: this.intl.t('secrets.wizard.keymgmt.displayProviderInstructions'),
      distribute: this.intl.t('secrets.wizard.keymgmt.distributeInstructions'),
    }[this.args.featureState];
  }
}
