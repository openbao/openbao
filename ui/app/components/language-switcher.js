import Component from '@glimmer/component';
import { action } from '@ember/object';
import { inject as service } from '@ember/service';

export default class LanguageSwitcherComponent extends Component {
  @service language;

  @action change(locale) {
    this.language.setLocale(locale);
  }
}
