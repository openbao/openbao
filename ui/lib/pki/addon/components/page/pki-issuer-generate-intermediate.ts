import Component from '@glimmer/component';
import { service } from '@ember/service';
import { tracked } from '@glimmer/tracking';
import type PkiActionModel from 'vault/vault/models/pki/action';
import type IntlService from 'ember-intl/services/intl';

interface Args {
  model: PkiActionModel;
}

export default class PagePkiIssuerGenerateIntermediateComponent extends Component<Args> {
  @service declare readonly intl: IntlService;

  @tracked title = '';

  constructor(owner: unknown, args: Args) {
    super(owner, args);
    this.title = this.intl.t('pki.titles.generateIntermediateCsr');
  }
}
