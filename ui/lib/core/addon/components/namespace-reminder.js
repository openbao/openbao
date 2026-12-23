/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: MPL-2.0
 */

import Component from '@glimmer/component';
import { inject as service } from '@ember/service';

const VERB_KEYS = ['saved', 'save', 'create', 'edit', 'enable', 'generate', 'perform', 'delete'];

export default class NamespaceReminder extends Component {
  @service namespace;
  @service intl;

  get showMessage() {
    return !this.namespace.inRootNamespace;
  }

  get mode() {
    return this.args.mode || 'edit';
  }

  get modeVerb() {
    // Режимы приходят из шаблонов в виде глагольных форм; неизвестные режимы
    // трактуем как «выполнен», чтобы сообщение оставалось осмысленным.
    const key = VERB_KEYS.includes(this.mode) ? this.mode : 'perform';
    return this.intl.t(`common.namespaceReminderVerbs.${key}`);
  }
}
