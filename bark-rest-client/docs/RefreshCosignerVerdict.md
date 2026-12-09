# RefreshCosignerVerdict

## Properties

Name | Type | Description | Notes
------------ | ------------- | ------------- | -------------
**required_count** | **i32** |  |
**safe** | Option<**bool**> | Advisory result for this VTXO. Absent when no wallet policy is configured. | [optional]
**status** | **String** | policy_off, awaiting_proof, invalid_proof, threshold_unmet, or threshold_met. |
**trusted_count** | **i32** |  |
**verified_identities** | **Vec<String>** | Verified external cosigner identities. |

[[Back to Model list]](../README.md#documentation-for-models) [[Back to API list]](../README.md#documentation-for-api-endpoints) [[Back to README]](../README.md)
