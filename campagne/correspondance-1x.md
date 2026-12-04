# Correspondance des tests 1.x avec la V2

Les douze fichiers de tests de la branche `main` (1.4.2) visaient pycryptodome,
click, le format de part en JSON et les métadonnées v1. Ils ne peuvent pas
tourner contre la V2. Ce document reprend chacun de leurs tests et indique l'un
des trois statuts suivants :

- **couvert** : le test V2 qui vérifie la même règle est nommé ;
- **sans objet** : la règle n'existe plus en V2, pour la raison indiquée ;
- **manquait** : rien en V2 ne la vérifiait. Le test a été ajouté à la campagne,
  ou noté pour fractum.

Les tests V2 cités sans chemin sont dans `tests/test_v2.py` de fractum. Les
autres chemins sont précisés : `tests/…` désigne fractum, `campagne/…` ce dépôt.

## test_core_crypto.py

| Test 1.x | Statut | En V2 |
|---|---|---|
| `test_share_generation_reconstruction`, `test_threshold_enforcement` | couvert | `campagne/tests/test_balayages.py::test_every_subset_up_to_seven`, exhaustif pour n ≤ 7 |
| `test_share_validation` | couvert | `tests/test_fuzz.py::test_recover_arbitrary_shares`, `test_damaged_share_is_set_aside` |
| `test_different_secrets_dont_leak` | couvert | `campagne/tests/test_statistiques.py::test_fewer_than_threshold_shares_look_the_same_for_any_secret` (χ² sur t − 1 parts) |
| `test_edge_cases` | couvert | `test_total_of_max_shares_is_accepted`, `campagne/tests/test_balayages.py::test_out_of_range_parameters` |
| `test_encryption_decryption_roundtrip` | couvert | `test_roundtrip_and_layout`, `test_round_trip_at_chunk_boundaries` (`tests/test_guards.py`) |
| `test_empty_file_encrypt_raises_or_decrypts_empty` | couvert | `test_empty_zip_roundtrip` |
| `test_same_key_different_files` | couvert | `test_each_file_has_its_own_salt_and_key` |
| `test_metadata_integrity`, `test_tampering_detection` | couvert | `test_any_modified_byte_fails_with_exit_3_and_no_plaintext`, `campagne/tests/test_balayages.py::test_every_bit_of_the_enc` |
| `test_invalid_key` | couvert | `campagne/tests/test_differentiel.py::test_wrong_key_refused_by_both` |
| `test_custom_metadata_preserved` | couvert | `campagne/tests/test_differentiel.py::test_fractum_encrypt_clean_room_decrypt` (en-tête relu par le décodeur indépendant) |
| `test_secure_clear_bytes`, `test_secure_clear_string`, `test_secure_clear_list` | sans objet | La V2 refuse d'effacer un objet immuable au lieu de faire semblant : `test_secure_clear_refuses_bytes` |
| `test_secure_clear_bytearray` | couvert | `tests/memscan.py` |
| `test_secure_context` | sans objet | `SecureContext` n'existe plus ; les tampons sont effacés dans des `finally`, vérifiés par `tests/memscan.py` |
| `test_secure_bytes_generation` | couvert | `test_random_key_fills_every_byte` (`tests/test_guards.py`), `campagne/tests/test_statistiques.py::test_random_key_nist` |

## test_disk_hygiene.py

| Test 1.x | Statut | En V2 |
|---|---|---|
| `test_encrypted_file_is_owner_only`, `test_recovered_plaintext_is_owner_only` | couvert | `test_outputs_are_private_whatever_the_umask` |
| `test_share_archives_are_owner_only` | couvert | `test_share_txt_and_archive_name` |
| `test_no_leftovers_after_successful_decrypt`, `test_no_leftovers_after_corrupt_share`, `test_no_leftovers_after_hash_mismatch` | couvert | `tests/test_faults.py`, `campagne/tests/test_balayages.py` (aucun fichier après chaque refus), `campagne/pannes.sh` (disque plein réel) |
| `test_plaintext_share_file_is_owner_only_while_it_exists`, `test_no_plaintext_shares_left_when_archiving_fails` | couvert | `test_no_share_in_clear_on_disk`, `test_encrypt_failure_on_nth_archive_removes_everything` (`tests/test_faults.py`) |

## test_error_messages.py

| Test 1.x | Statut | En V2 |
|---|---|---|
| `test_insufficient_shares_message_includes_counts` | couvert | `test_too_few_shares_exit_2` |
| `test_duplicate_indices_message_names_duplicates`, `test_duplicate_indices_message_contains_actual_index` | couvert | `test_same_number_different_content_is_reported`, `test_duplicate_number_first_does_not_hide_the_others` (`tests/test_guards.py`) |
| `test_reconstruction_failure_message_is_descriptive` | couvert | `test_damaged_share_is_set_aside` |
| `test_invalid_threshold_message`, `test_threshold_exceeds_shares_message` | couvert | `test_threshold_one_and_out_of_range_refused` |
| `test_shares_exceed_255_message` | couvert | La limite est 16 (bc-shamir) : `campagne/tests/test_balayages.py::test_out_of_range_parameters` |
| `test_empty_secret_message`, `test_secret_too_long_message` | sans objet | La clé vient toujours de `random_key` et fait 32 octets ; aucun secret n'est fourni par l'utilisateur |
| `test_empty_label_message` | couvert | `test_encrypt_refuses_existing_enc_and_non_zip` (le libellé est exigé par `encrypt`) |
| `test_corrupted_share_message_names_index_and_file`, `test_missing_share_key_message_names_file` | couvert | `test_damaged_share_is_set_aside`, `test_bad_checksum_share_is_set_aside` |
| `test_incompatible_threshold_message_names_file`, `test_incompatible_label_message_names_file` | couvert | `test_shares_of_another_set_are_ignored` : en V2 l'identifiant de jeu tranche, pas le libellé |
| `test_no_valid_files_message` | couvert | `test_empty_directory_exit_2` |
| `test_encrypt_invalid_threshold_exits_1_with_error`, `test_encrypt_threshold_exceeds_shares_exits_1` | couvert | `test_threshold_one_and_out_of_range_refused` |
| `test_decrypt_corrupted_share_exits_1_and_names_share` | couvert | `test_damaged_share_is_set_aside`, code 2 en V2 (décision 33) |
| `test_decrypt_wrong_key_exits_1_with_error` | couvert | `test_any_modified_byte_fails_with_exit_3_and_no_plaintext`, code 3 en V2 |
| `test_decrypt_missing_shares_dir_exits_1`, `test_decrypt_output_already_exists_exits_1` | couvert | `test_decrypt_never_replaces_a_file_that_appears`, `campagne/tests/test_messages.py::test_output_exists_and_encrypt_with_existing_shares` |
| `test_context_clears_buffer_on_exception`, `test_context_clears_buffer_on_normal_exit` | sans objet | `SecureContext` n'existe plus |
| `test_decrypt_unreadable_enc_file_exits_1`, `test_encrypt_input_file_unreadable_exits_1` | couvert | `tests/test_faults.py` fait échouer chaque appel système, ouverture comprise |
| `test_share_with_string_share_index_is_handled`, `test_share_with_float_threshold_causes_error`, `test_share_with_negative_share_index_is_rejected`, `test_share_with_missing_share_index_field_is_rejected` | couvert | La part n'est plus un JSON mais un share.txt : `tests/test_fuzz.py::test_share_txt_mutations` |
| `test_shares_from_different_encryptions_cannot_decrypt`, `test_cli_with_full_metadata_shares_from_different_runs_exits_1` | couvert | `test_shares_of_another_set_are_ignored`, `campagne/tests/test_differentiel.py::test_clean_room_set_with_one_share_from_another_set` |
| `test_encrypt_fails_on_old_python_version` | sans objet | Python est celui de l'image, fixé dans le Dockerfile |

## test_file_corruption.py

| Test 1.x | Statut | En V2 |
|---|---|---|
| `TestStructuralTruncation` | couvert | `test_cut_files_are_truncated` (`tests/test_guards.py`), `campagne/tests/test_balayages.py::test_every_truncation_and_extension`, toutes les longueurs |
| `TestMetadataLengthBoundaries` | couvert | `test_header_size_limit_is_inclusive` (`tests/test_guards.py`) |
| `TestCryptographicTampering` | couvert | `campagne/tests/test_balayages.py::test_every_bit_of_the_enc`, chaque bit du nonce, du chiffré et du tag |
| `test_unknown_version_raises_incompatible_error_naming_version` | couvert | `test_other_versions_are_refused` (`tests/test_guards.py`) |
| `test_metadata_replaced_with_plain_string_raises_corrupt_error`, `test_metadata_replaced_with_binary_garbage_raises_corrupt_error`, `test_metadata_with_control_characters_raises_corrupt_error` | couvert | `tests/test_fuzz.py::test_enc_header_mutations`, `test_enc_header_json_fields` |
| `test_metadata_modified_causes_aad_mismatch_and_mac_failure` | couvert | `campagne/tests/test_balayages.py::test_every_bit_of_the_header_through_the_cli` |
| `TestShareKeyEncoding` | sans objet | Plus de clé de part en hex ou base64 : 24 mots BIP39 avec somme de contrôle, `test_bad_checksum_share_is_set_aside` |

## test_functional.py

| Test 1.x | Statut | En V2 |
|---|---|---|
| `test_encrypt_decrypt_small_file` | couvert | `test_roundtrip_and_layout` |
| `test_different_threshold_combinations` | couvert | `campagne/tests/test_balayages.py::test_every_subset_up_to_seven`, `test_sixteen_shares_every_x` |
| `test_archive_creation_extraction` | couvert | `test_share_txt_and_archive_name`, `tests/offline.sh` |
| `test_interactive_mode` | manquait en partie | Voir test_interactive_mode.py ci-dessous |
| `test_cross_platform_compatibility` | sans objet | La V2 ne tourne que dans son image Linux |
| `test_corrupted_shares`, `test_insufficient_shares` | couvert | `test_damaged_share_is_set_aside`, `test_too_few_shares_exit_2` |
| `test_file_access_issues` | couvert | `tests/test_faults.py` |
| `test_incorrect_keys` | couvert | `campagne/tests/test_differentiel.py::test_wrong_key_refused_by_both`, `campagne/tests/test_messages.py::test_shares_of_another_key_under_the_same_set_id` |

## test_interactive_mode.py

| Test 1.x | Statut | En V2 |
|---|---|---|
| `test_threshold_below_two_is_refused_and_reprompted`, `test_total_below_threshold_is_refused_and_reprompted`, `test_a_refused_path_is_followed_by_an_accepted_one` | couvert en partie | `test_interactive_error_asks_again` ne vérifie que le chemin d'un fichier absent au déchiffrement |
| `test_guided_encrypt_produces_the_same_shares_as_the_flags` | manquait | À ajouter dans fractum : rien ne vérifie que le chiffrement guidé produit un `.enc` et des archives équivalents à ceux de `encrypt` |
| `test_an_empty_answer_to_a_confirm_reprompts_rather_than_defaulting`, `test_a_nonexistent_input_file_is_refused_before_anything_is_written` | manquait | À ajouter dans fractum, mode guidé |
| `test_reusing_a_minimal_share_set_takes_total_from_the_threshold`, `test_a_directory_without_any_share_file_is_reported_not_swallowed`, `test_a_full_metadata_share_set_carries_its_label_over` | manquait | À ajouter dans fractum : la réutilisation de parts par le mode guidé |
| `test_guided_decrypt_round_trips_a_file_encrypted_by_the_guided_mode`, `test_choosing_manual_entry_does_not_ask_for_a_directory` | couvert en partie | `test_words_entry` passe par `prompt_words`, pas par le menu |
| `test_quit_leaves_immediately`, `test_an_out_of_range_choice_is_rejected_and_the_menu_returns`, `test_declining_another_operation_ends_the_session` | manquait | À ajouter dans fractum, menu |

Le mode guidé reste à couvrir dans la suite de fractum plutôt qu'ici : il change
à chaque PR qui touche `src/cli/interactive.py`.

## test_memory_security.py

| Test 1.x | Statut | En V2 |
|---|---|---|
| `TestMlockLinux` | couvert | `test_mlockall_flags_and_result` (`tests/test_guards.py`), `test_process_protection_takes_effect` (relit `VmLck`) |
| `TestSecureClearCompleteness` | couvert | `tests/memscan.py`, `test_secure_clear_refuses_bytes` |
| `test_buffer_referenced_in_traceback_frame_is_zeroed`, `test_key_not_in_exception_str_after_secure_context` | couvert | `tests/memscan.py` lit la mémoire du processus après chaque commande |
| `test_tampered_tag_error_does_not_leak_key`, `test_wrong_key_error_does_not_leak_key`, `test_incompatible_version_error_does_not_leak_key` | manquait | Ajouté : `campagne/tests/test_messages.py`, la clé et les parts (hex, base64, octets, suites de trois mots) absentes de toute sortie de `decrypt`, en succès comme en échec, et de `encrypt --existing-shares` |
| `TestNoTempFilesLeaked` | couvert | `tests/test_faults.py`, `campagne/tests/test_balayages.py`, `campagne/pannes.sh` |

## test_minimal_metadata.py

| Test 1.x | Statut | En V2 |
|---|---|---|
| `TestDefaultShareFields`, `TestFullMetadataShareFields`, `TestLabelHandlingInDefaultMode` | sans objet | La V2 n'a qu'un format de part : share.txt porte toujours le jeu, le numéro, le seuil et le libellé |
| `TestMinimalModeRoundTrip`, `TestHighThresholdInDefaultMode` | sans objet | Le repli à un seuil de trois sans métadonnées n'existe plus. Seuils élevés : `test_sixteen_shares_end_to_end` |
| `TestReusingMinimalShares` | couvert | Réutilisation dans `test_roundtrip_and_layout` (ligne `existing_shares`), et `campagne/tests/test_differentiel.py::test_existing_shares_encrypt_clean_room_decrypt` pour un jeu écrit hors de fractum |

## test_package_integrity.py

| Test 1.x | Statut | En V2 |
|---|---|---|
| `TestPackagesDirectory`, `TestChecksumsFile` | couvert | `tests/check_dependencies.py --pypi` |
| `test_pycryptodome_is_shipped_for_the_three_supported_platforms` | sans objet | Plus de pycryptodome dans fractum, et une seule plateforme |
| `TestReleaseSignature` | couvert | `tests/signature.sh` : manifeste signé vérifié par `bootstrap-linux.sh` |

## test_properties.py

| Test 1.x | Statut | En V2 |
|---|---|---|
| `TestShareSplittingProperties` | couvert | `campagne/tests/test_balayages.py`, exhaustif là où 1.x échantillonnait ; `test_a_share_never_contains_the_secret_verbatim` par le χ² de `test_statistiques.py` |
| `TestShareManagerValidationProperties` : seuil, total, libellé | couvert | `test_threshold_one_and_out_of_range_refused`, `tests/test_fuzz.py::test_enc_header_json_fields` |
| `test_a_secret_longer_than_32_bytes_is_always_rejected`, `test_a_secret_shorter_than_32_bytes_comes_back_zero_padded` | sans objet | Aucun secret fourni par l'utilisateur |
| `TestEncryptionProperties` | couvert | `campagne/tests/test_differentiel.py` dans les deux sens, `campagne/tests/test_balayages.py::test_every_bit_of_the_enc` |
| `test_a_file_survives_losing_every_share_above_the_threshold` | couvert | `campagne/tests/test_balayages.py::test_every_subset_up_to_seven` |

## test_release_1_4_2.py

| Test 1.x | Statut | En V2 |
|---|---|---|
| `TestSecureClearRefusesImmutable` | couvert | `test_secure_clear_refuses_bytes` |
| `TestKeyMaterialIsWipeable` | couvert | `test_failed_interpolation_is_wiped` (`tests/test_guards.py`), `tests/memscan.py` |
| `TestCoreDumpsAreDisabled`, `TestCoreDumpFallback` | couvert | `test_core_dumps_off`, `test_dumpable_cleared_and_read_back`, `test_core_limit_failure_is_reported` |
| `TestSharesDirectoryIsNeverReused` | couvert | Comportement changé : la V2 refuse d'écrire sur une archive existante au lieu d'ouvrir un sous-dossier numéroté, `test_existing_archive_or_symlink_is_refused` |

## test_share_metadata.py

| Test 1.x | Statut | En V2 |
|---|---|---|
| `TestValidateGuards` | couvert | `test_threshold_one_and_out_of_range_refused`, `test_total_of_max_shares_is_accepted`, `tests/test_fuzz.py::test_enc_header_json_fields` |
| `TestFromShareInfoFallbacks` | sans objet | Plus de `ShareInfo` JSON ni de valeurs de repli |
