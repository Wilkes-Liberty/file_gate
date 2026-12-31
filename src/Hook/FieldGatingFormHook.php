<?php

declare(strict_types=1);

namespace Drupal\file_gate\Hook;

use Drupal\Core\Entity\EntityFormInterface;
use Drupal\Core\Entity\EntityTypeManagerInterface;
use Drupal\Core\Form\FormStateInterface;
use Drupal\Core\Form\SubformStateInterface;
use Drupal\Core\Hook\Attribute\Hook;
use Drupal\Core\Messenger\MessengerInterface;
use Drupal\Core\StringTranslation\StringTranslationTrait;
use Drupal\field\Entity\FieldStorageConfig;
use Drupal\field\FieldConfigInterface;
use Drupal\field\FieldStorageConfigInterface;
use Drupal\file_gate\GateMethodManager;
use Symfony\Component\DependencyInjection\Attribute\Autowire;

/**
 * Field config edit form: gating controls, validation, and persistence.
 */
final class FieldGatingFormHook {

  use StringTranslationTrait;

  /**
   * Constructs the hook class.
   */
  public function __construct(
    #[Autowire(service: 'plugin.manager.file_gate.gate_method')]
    private readonly GateMethodManager $gateMethodManager,
    private readonly EntityTypeManagerInterface $entityTypeManager,
    private readonly MessengerInterface $messenger,
  ) {}

  /**
   * Implements hook_form_FORM_ID_alter() for the field config edit form.
   */
  #[Hook('form_field_config_edit_form_alter')]
  public function alter(array &$form, FormStateInterface $form_state): void {
    $form_object = $form_state->getFormObject();
    if (!$form_object instanceof EntityFormInterface) {
      return;
    }
    $field_config = $form_object->getEntity();
    if (!$field_config instanceof FieldConfigInterface) {
      return;
    }
    $field_storage = $field_config->getFieldStorageDefinition();
    // Only file-based fields can be gated; gating requires private storage,
    // which is only meaningful where the field has a uri_scheme storage
    // setting.
    if (!$field_storage instanceof FieldStorageConfigInterface || !array_key_exists('uri_scheme', $field_storage->getSettings())) {
      return;
    }

    $method_options = [];
    foreach ($this->gateMethodManager->getDefinitions() as $id => $definition) {
      $method_options[$id] = $definition['label'] ?? $id;
    }

    $gated = (bool) $field_storage->getThirdPartySetting('file_gate', 'gated', FALSE);

    // The entity builder below applies gating before core's own storage save,
    // so the submit handler cannot tell from the storage whether gating
    // changed.
    $form['#file_gate_was_gated'] = $gated;

    $form['file_gate'] = [
      '#type' => 'details',
      '#title' => $this->t('File Gate'),
      '#open' => $gated,
      '#weight' => 10,
    ];
    $form['file_gate']['file_gate_gated'] = [
      '#type' => 'checkbox',
      '#title' => $this->t('Gate access to these files'),
      // Flatten the value to the top level so it is easy to read in the submit
      // handler and to target from #states selectors.
      '#parents' => ['file_gate_gated'],
      '#default_value' => $gated,
      '#description' => $this->t('Deny the normal <em>/system/files</em> path for this field’s private files and deliver them only through File Gate’s signed route after a gate method approves the request. Enabling this <strong>forces and locks the private file system</strong> for this field.'),
    ];
    $form['file_gate']['file_gate_method'] = [
      '#type' => 'select',
      '#title' => $this->t('Gate method'),
      '#parents' => ['file_gate_method'],
      '#options' => $method_options,
      '#default_value' => $field_storage->getThirdPartySetting('file_gate', 'method') ?: 'signed_url',
      '#description' => $this->t('How a request proves it passed the gate. The selected method’s options appear below.'),
      '#states' => [
        'visible' => [
          ':input[name="file_gate_gated"]' => ['checked' => TRUE],
        ],
      ],
    ];

    // Fields are not marked #required, because #states-hidden elements still
    // validate server-side — methods fail closed at runtime when misconfigured.
    $current_method = $field_storage->getThirdPartySetting('file_gate', 'method') ?: 'signed_url';
    $current_settings = (array) $field_storage->getThirdPartySetting('file_gate', 'method_settings', []);
    $form['file_gate']['file_gate_settings'] = [
      '#type' => 'container',
      '#parents' => ['file_gate_settings'],
      '#tree' => TRUE,
    ];
    foreach ($method_options as $id => $label) {
      $method_settings = $id === $current_method ? $current_settings : [];
      $subform = $this->gateMethodManager->createInstance($id, $method_settings)->fieldSettingsForm($method_settings);
      if (!$subform) {
        continue;
      }
      $form['file_gate']['file_gate_settings'][$id] = [
        '#type' => 'fieldset',
        '#title' => $this->t('@label settings', ['@label' => $label]),
        '#states' => [
          'visible' => [
            ':input[name="file_gate_gated"]' => ['checked' => TRUE],
            ':input[name="file_gate_method"]' => ['value' => $id],
          ],
        ],
      ] + $subform;
    }

    // Reflect the private-storage lock in the UI when gating is enabled.
    // Enforcement is server-side in the submit handler, so this is a usability
    // signal (and does not fight core's own uri_scheme locking on fields with
    // data).
    if (isset($form['field_storage']['subform']['settings']['uri_scheme'])) {
      $form['field_storage']['subform']['settings']['uri_scheme']['#states']['disabled'][':input[name="file_gate_gated"]'] = ['checked' => TRUE];
      $form['field_storage']['subform']['settings']['uri_scheme']['#description'] = $this->t('File Gate forces this to “Private” while gating is enabled for this field.');
    }

    // Core saves the field storage from this subform before the submit handler
    // below runs. Without this builder that save still carries the previous
    // gated flag next to the newly chosen scheme, so ungating a field and
    // moving it to public in one submit would be refused by the save guard.
    if (isset($form['field_storage']['subform'])) {
      // String Class::method so CallableResolver can instantiate this hook
      // class. [ClassName, method] arrays are only native-callable when the
      // method is static, which these are not.
      $form['field_storage']['subform']['#entity_builders'][] = self::class . '::fieldStorageEntityBuilder';
    }

    $form['#validate'][] = self::class . '::validate';
    $form['actions']['submit']['#submit'][] = self::class . '::submit';
  }

  /**
   * Entity builder: applies the gating controls to the storage core saves.
   *
   * @param string $entity_type_id
   *   The entity type id.
   * @param \Drupal\field\FieldStorageConfigInterface $field_storage
   *   The field storage being built from the subform.
   * @param array $form
   *   The storage subform.
   * @param \Drupal\Core\Form\FormStateInterface $form_state
   *   The subform state.
   */
  public function fieldStorageEntityBuilder(string $entity_type_id, FieldStorageConfigInterface $field_storage, array &$form, FormStateInterface $form_state): void {
    $complete = $form_state instanceof SubformStateInterface ? $form_state->getCompleteFormState() : $form_state;
    if (!$complete->hasValue('file_gate_gated')) {
      return;
    }
    $this->applyFieldGating(
      $field_storage,
      (bool) $complete->getValue('file_gate_gated'),
      (string) ($complete->getValue('file_gate_method') ?: 'signed_url'),
    );
  }

  /**
   * Validation handler for the gating controls on the field config edit form.
   */
  public function validate(array &$form, FormStateInterface $form_state): void {
    if (!$form_state->getValue('file_gate_gated')) {
      return;
    }

    $method = (string) ($form_state->getValue('file_gate_method') ?: '');
    $options = $form['file_gate']['file_gate_method']['#options'] ?? [];
    if ($method === '' || !isset($options[$method])) {
      $form_state->setErrorByName('file_gate_method', $this->t('Select a valid gate method.'));
      return;
    }

    // Let the selected method validate its own submitted settings, mirroring
    // how the submit handler resolves the plugin and its values.
    // Feature-detected: fieldSettingsValidate() lives on GateMethodBase, not
    // the interface, so third-party methods implementing the interface
    // directly keep working.
    $values = (array) ($form_state->getValue(['file_gate_settings', $method]) ?? []);
    $plugin = $this->gateMethodManager->createInstance($method, []);
    if (method_exists($plugin, 'fieldSettingsValidate')) {
      $plugin->fieldSettingsValidate($values, $form_state);
    }

    $form_object = $form_state->getFormObject();
    if (!$form_object instanceof EntityFormInterface) {
      return;
    }
    $field_config = $form_object->getEntity();
    if (!$field_config instanceof FieldConfigInterface) {
      return;
    }
    $field_storage = $field_config->getFieldStorageDefinition();
    // hasData() is declared on the concrete FieldStorageConfig, not on
    // FieldStorageConfigInterface and not on the base storage definition that
    // getFieldStorageDefinition() is typed to return. A base field cannot be
    // gated through this form anyway, so narrowing here loses nothing.
    if (!$field_storage instanceof FieldStorageConfig) {
      return;
    }
    // Judge the stored scheme, not the one on the entity being built: the
    // entity builder has already forced that one to private, and the question
    // here is where the field's existing files are. A new field has no stored
    // storage and no data.
    $stored = $this->entityTypeManager->getStorage('field_storage_config')->loadUnchanged($field_storage->id());
    if (!$stored instanceof FieldStorageConfig) {
      return;
    }
    if ($stored->hasData() && $stored->getSetting('uri_scheme') !== 'private') {
      $form_state->setErrorByName('file_gate_gated', $this->t('This field already stores files in the %scheme file system. Gating requires private storage, which cannot be changed once a field has data. Create a new private field to gate.', [
        '%scheme' => $stored->getSetting('uri_scheme'),
      ]));
    }
  }

  /**
   * Submit handler that persists the gating settings onto the field storage.
   */
  public function submit(array &$form, FormStateInterface $form_state): void {
    $form_object = $form_state->getFormObject();
    if (!$form_object instanceof EntityFormInterface) {
      return;
    }
    $field_config = $form_object->getEntity();
    if (!$field_config instanceof FieldConfigInterface) {
      return;
    }
    // Re-load the field storage fresh so we persist onto the just-saved entity
    // and do not clobber concurrent changes from the main form flow.
    $field_storage = FieldStorageConfig::loadByName($field_config->getTargetEntityTypeId(), $field_config->getName());
    if ($field_storage === NULL) {
      return;
    }

    $gated = (bool) $form_state->getValue('file_gate_gated');
    $method = (string) ($form_state->getValue('file_gate_method') ?: 'signed_url');
    $changed = $this->applyFieldGating($field_storage, $gated, $method);

    if ($gated) {
      // Persist the selected method's own settings, normalized by the plugin.
      $values = (array) ($form_state->getValue(['file_gate_settings', $method]) ?? []);
      $method_settings = $this->gateMethodManager
        ->createInstance($method, [])
        ->fieldSettingsSubmit($values);
      if ($field_storage->getThirdPartySetting('file_gate', 'method_settings', []) !== $method_settings) {
        $field_storage->setThirdPartySetting('file_gate', 'method_settings', $method_settings);
        $changed = TRUE;
      }
    }
    else {
      if ($field_storage->getThirdPartySetting('file_gate', 'method_settings', []) !== []) {
        $field_storage->unsetThirdPartySetting('file_gate', 'method_settings');
        $changed = TRUE;
      }
    }

    if ($changed) {
      $field_storage->save();
    }
    if ($changed || (bool) ($form['#file_gate_was_gated'] ?? $gated) !== $gated) {
      $this->messenger->addStatus($gated
        ? $this->t('File Gate is now protecting %field; its files are stored privately and delivered only through the gated route.', ['%field' => $field_storage->getName()])
        : $this->t('File Gate protection was removed from %field.', ['%field' => $field_storage->getName()]));
    }
  }

  /**
   * Applies (or removes) File Gate settings on a field storage.
   *
   * @param \Drupal\field\FieldStorageConfigInterface $field_storage
   *   The field storage to mutate (not saved by this function).
   * @param bool $gated
   *   Whether the field should be gated.
   * @param string $method
   *   The gate method plugin id to record when gating is enabled.
   *
   * @return bool
   *   TRUE if the field storage was changed and needs saving; FALSE otherwise.
   */
  public function applyFieldGating(FieldStorageConfigInterface $field_storage, bool $gated, string $method): bool {
    $changed = FALSE;

    if ($gated) {
      // Force private storage — a public file cannot be gated.
      if ($field_storage->getSetting('uri_scheme') !== 'private') {
        $field_storage->setSetting('uri_scheme', 'private');
        $changed = TRUE;
      }
      if (!$field_storage->getThirdPartySetting('file_gate', 'gated', FALSE)) {
        $field_storage->setThirdPartySetting('file_gate', 'gated', TRUE);
        $changed = TRUE;
      }
      if ($field_storage->getThirdPartySetting('file_gate', 'method') !== $method) {
        $field_storage->setThirdPartySetting('file_gate', 'method', $method);
        $changed = TRUE;
      }
    }
    elseif ($field_storage->getThirdPartySetting('file_gate', 'gated', FALSE)) {
      // Remove gating; leave the storage scheme as the operator now chooses.
      $field_storage->unsetThirdPartySetting('file_gate', 'gated');
      $field_storage->unsetThirdPartySetting('file_gate', 'method');
      $changed = TRUE;
    }

    return $changed;
  }

}
