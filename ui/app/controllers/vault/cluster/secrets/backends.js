/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: MPL-2.0
 */
import Controller from '@ember/controller';
import { inject as service } from '@ember/service';
import { action } from '@ember/object';
import { tracked } from '@glimmer/tracking';
import { createCache, getValue } from '@glimmer/tracking/primitives/cache';
import { dropTask } from 'ember-concurrency';
import clamp from 'vault/utils/clamp';
import config from 'vault/config/environment';

const { DEFAULT_PAGE_SIZE } = config.APP;

export default class VaultClusterSecretsBackendController extends Controller {
  @service flashMessages;

  queryParams = ['page'];

  @tracked page = 1;
  @tracked secretEngineOptions = [];
  @tracked selectedEngineType = null;
  @tracked selectedEngineName = null;
  @tracked showInternalEngines = false;

  #displayableBackendsCache = createCache(() =>
    this.model
      .filter((be) => be.shouldIncludeInList && (this.showInternalEngines || !be.isInternal))
      // show supported secret engines first and then organize those by id.
      .sort((a, b) => b.isSupportedBackend - a.isSupportedBackend || a.id.localeCompare(b.id))
  );
  get displayableBackends() {
    return getValue(this.#displayableBackendsCache);
  }

  @action
  toggleShowInternalEngines(checked) {
    this.showInternalEngines = checked;
    this.page = 1;
  }

  get sortedDisplayableBackends() {
    const sortedBackends = this.displayableBackends;

    // return an options list to filter by engine type, ex: 'kv'
    if (this.selectedEngineType) {
      // check first if the user has also filtered by name.
      if (this.selectedEngineName) {
        return sortedBackends.filter((backend) => this.selectedEngineName === backend.id);
      }
      // otherwise filter by engine type
      return sortedBackends.filter((backend) => this.selectedEngineType === backend.engineType);
    }

    // return an options list to filter by engine name, ex: 'secret'
    if (this.selectedEngineName) {
      return sortedBackends.filter((backend) => this.selectedEngineName === backend.id);
    }
    // no filters, return full sorted list.
    return sortedBackends;
  }

  get lastPage() {
    return Math.ceil(this.sortedDisplayableBackends.length / DEFAULT_PAGE_SIZE);
  }

  get currentPage() {
    return clamp(this.page, 1, this.lastPage);
  }

  // only the current page is rendered, rendering every mount is slow
  get paginatedBackends() {
    const end = this.currentPage * DEFAULT_PAGE_SIZE;
    return this.sortedDisplayableBackends.slice(end - DEFAULT_PAGE_SIZE, end);
  }

  get secretEngineArrayByType() {
    const arrayOfAllEngineTypes = this.sortedDisplayableBackends.map((modelObject) => modelObject.engineType);
    // filter out repeated engineTypes (e.g. [kv, kv] => [kv])
    const arrayOfUniqueEngineTypes = [...new Set(arrayOfAllEngineTypes)];

    return arrayOfUniqueEngineTypes.map((engineType) => ({
      name: engineType,
      id: engineType,
    }));
  }

  get secretEngineArrayByName() {
    return this.sortedDisplayableBackends.map((modelObject) => ({
      name: modelObject.id,
      id: modelObject.id,
    }));
  }

  @action
  filterEngineType([type]) {
    this.selectedEngineType = type;
    this.page = 1;
  }

  @action
  filterEngineName([name]) {
    this.selectedEngineName = name;
    this.page = 1;
  }

  @dropTask
  *disableEngine(engine) {
    const { engineType, path } = engine;
    try {
      yield engine.destroyRecord();
      this.flashMessages.success(`The ${engineType} Secrets Engine at ${path} has been disabled.`);
    } catch (err) {
      this.flashMessages.danger(
        `There was an error disabling the ${engineType} Secrets Engine at ${path}: ${err.errors.join(' ')}.`
      );
    }
  }
}
