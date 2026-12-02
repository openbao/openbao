/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: MPL-2.0
 */

import Component from '@glimmer/component';
import { service } from '@ember/service';
import { action } from '@ember/object';
import { task } from 'ember-concurrency';
import { waitFor } from '@ember/test-waiters';
import errorMessage from 'vault/utils/error-message';
import type FlashMessageService from 'vault/services/flash-messages';
import type DownloadService from 'vault/services/download';
import type PkiCertificateBaseModel from 'vault/models/pki/certificate/base';
import type IntlService from 'ember-intl/services/intl';

interface Args {
  model: PkiCertificateBaseModel;
  onRevoke?: CallableFunction;
  onBack?: CallableFunction;
}

export default class PkiCertificateDetailsComponent extends Component<Args> {
  @service declare readonly flashMessages: FlashMessageService;
  @service declare readonly download: DownloadService;
  @service declare readonly intl: IntlService;

  @action
  downloadCert() {
    try {
      const formattedSerial = this.args.model.serialNumber?.replace(/(\s|:)+/g, '-');
      this.download.pem(formattedSerial, this.args.model.certificate);
      this.flashMessages.info(this.intl.t('pki.downloadStarted'));
    } catch (err) {
      this.flashMessages.danger(errorMessage(err, this.intl.t('pki.errors.downloadCertificate')));
    }
  }

  @task
  @waitFor
  *revoke() {
    try {
      // the adapter updateRecord method calls the revoke endpoint since it is the only way to update a cert
      yield this.args.model.save();
      this.flashMessages.success(this.intl.t('pki.certificateRevoked'));
      if (this.args.onRevoke) {
        this.args.onRevoke();
      }
    } catch (error) {
      this.flashMessages.danger(errorMessage(error, this.intl.t('pki.errors.revokeCertificate')));
    }
  }
}
