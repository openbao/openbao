import Helper from '@ember/component/helper';
import { inject as service } from '@ember/service';
import { capitalize } from 'vault/helpers/capitalize';
import { dasherize } from 'vault/helpers/dasherize';
import { humanize } from 'vault/helpers/humanize';

// Label for a form field: the explicit `label` option, otherwise the
// `common.fields.<attr-name>` translation, otherwise a humanized attr name.
export default class AttrLabelHelper extends Helper {
  @service intl;

  compute([attr, shouldCapitalize = true]) {
    const label = attr?.options?.label;
    if (label) return label;
    const name = attr?.name;
    if (!name) return '';
    const key = `common.fields.${dasherize([name])}`;
    if (this.intl.exists(key)) return this.intl.t(key);
    const humanized = humanize([dasherize([name])]);
    return shouldCapitalize === false ? humanized : capitalize([humanized]);
  }
}
