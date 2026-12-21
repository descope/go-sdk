package mgmt

import (
	"context"

	"github.com/descope/go-sdk/descope"
	"github.com/descope/go-sdk/descope/api"
	"github.com/descope/go-sdk/descope/internal/utils"
	"github.com/descope/go-sdk/descope/sdk"
)

type sso struct {
	managementBase
}

var _ sdk.SSO = &sso{}

func (s *sso) LoadSettings(ctx context.Context, tenantID string, ssoID string) (*descope.SSOTenantSettingsResponse, error) {
	if tenantID == "" {
		return nil, utils.NewInvalidArgumentError("tenantID")
	}

	req := &api.HTTPRequest{
		QueryParams: map[string]string{"tenantId": tenantID},
	}
	if len(ssoID) > 0 {
		req.QueryParams["ssoId"] = ssoID
	}
	res, err := s.client.DoGetRequest(ctx, api.Routes.ManagementSSOLoadSettings(), req, "")
	if err != nil {
		return nil, err
	}
	return unmarshalSSOTenantSettingsResponse(res)
}

func (s *sso) LoadAllSettings(ctx context.Context, tenantID string) ([]*descope.SSOTenantSettingsResponse, error) {
	if tenantID == "" {
		return nil, utils.NewInvalidArgumentError("tenantID")
	}

	req := &api.HTTPRequest{
		QueryParams: map[string]string{"tenantId": tenantID},
	}
	res, err := s.client.DoGetRequest(ctx, api.Routes.ManagementSSOLoadAllSettings(), req, "")
	if err != nil {
		return nil, err
	}
	return unmarshalSSOTenantAllSettingsResponse(res)
}

func (s *sso) ConfigureSAMLSettings(ctx context.Context, tenantID string, settings *descope.SSOSAMLSettings, redirectURL string, domains []string, ssoID string) error {
	if tenantID == "" {
		return utils.NewInvalidArgumentError("tenantID")
	}

	if settings == nil {
		return utils.NewInvalidArgumentError("settings")
	}

	if settings.IdpURL == "" {
		return utils.NewInvalidArgumentError("idpURL")
	}

	if settings.IdpCert == "" {
		return utils.NewInvalidArgumentError("idpCert")
	}

	if settings.IdpEntityID == "" {
		return utils.NewInvalidArgumentError("idpEntityID")
	}

	mappings := []map[string]any{}
	for i := range settings.RoleMappings {
		mappings = append(mappings, map[string]any{
			"groups":   settings.RoleMappings[i].Groups,
			"roleName": settings.RoleMappings[i].Role,
		})
	}
	fgaMappings := parseFgaMappings(settings.FgaMappings)

	req := map[string]any{
		"tenantId": tenantID,
		"settings": map[string]any{
			"idpUrl":           settings.IdpURL,
			"entityId":         settings.IdpEntityID,
			"idpCert":          settings.IdpCert,
			"roleMappings":     mappings,
			"attributeMapping": settings.AttributeMapping,
			"spACSUrl":         settings.SpACSUrl,
			"spEntityId":       settings.SpEntityID,
			"defaultSSORoles":  settings.DefaultSSORoles,
			"groupsPriority":   settings.GroupsPriority,
			// always sent: the server takes the settings object as a full replacement, so omitting the
			// flag on an update would silently turn request signing back on
			"disableSignRequest": settings.DisableSignRequest,
		},
		"redirectUrl": redirectURL,
		"domains":     domains,
	}
	if len(ssoID) > 0 {
		req["ssoId"] = ssoID
	}
	if settings.IgnoreDomainVerification {
		req["ignoreDomainVerification"] = true
	}
	if len(fgaMappings) > 0 {
		req["settings"].(map[string]any)["fgaMappings"] = fgaMappings
	}
	if settings.ConfigFGATenantIDResourcePrefix != "" {
		req["settings"].(map[string]any)["configFGATenantIDResourcePrefix"] = settings.ConfigFGATenantIDResourcePrefix
	}
	if settings.ConfigFGATenantIDResourceSuffix != "" {
		req["settings"].(map[string]any)["configFGATenantIDResourceSuffix"] = settings.ConfigFGATenantIDResourceSuffix
	}
	if settings.AuthenticationOnly != nil {
		// Deliberately unlike disableSignRequest above, which is sent unconditionally because it is a
		// plain bool the server cannot tell apart from "not set". authenticationOnly is optional on the
		// wire, so the server keeps the stored classification for a request that omits it - that
		// field-level exception is what stops an ordinary settings save from silently putting a
		// verification connection back in the business of creating users. Send false to clear it.
		req["settings"].(map[string]any)["authenticationOnly"] = *settings.AuthenticationOnly
	}
	if settings.JITDisabled != nil {
		// Optional on the wire like authenticationOnly: omitting it keeps the stored value.
		req["settings"].(map[string]any)["jitDisabled"] = *settings.JITDisabled
	}
	addSAMLAcceptedAudiences(req["settings"].(map[string]any), settings.AcceptedAudiences)
	addSAMLSingleLogoutSettings(req["settings"].(map[string]any), settings.SingleLogoutEnabled, settings.IdpSingleLogoutURL)
	if clearsDefaultSSORoles(settings.DefaultSSORoles) {
		req["settings"].(map[string]any)["replaceDefaultSSORoles"] = true
	}
	addDefaultFgaRelations(req["settings"].(map[string]any), settings.DefaultFgaRelations)
	_, err := s.client.DoPostRequest(ctx, api.Routes.ManagementSSOSAMLSettings(), req, nil, "")
	return err
}

func (s *sso) ConfigureSAMLSettingsByMetadata(ctx context.Context, tenantID string, settings *descope.SSOSAMLSettingsByMetadata, redirectURL string, domains []string, ssoID string) error {
	if tenantID == "" {
		return utils.NewInvalidArgumentError("tenantID")
	}

	if settings == nil {
		return utils.NewInvalidArgumentError("settings")
	}

	if settings.IdpMetadataURL == "" {
		return utils.NewInvalidArgumentError("idpMetadataURL")
	}

	mappings := []map[string]any{}
	for i := range settings.RoleMappings {
		mappings = append(mappings, map[string]any{
			"groups":   settings.RoleMappings[i].Groups,
			"roleName": settings.RoleMappings[i].Role,
		})
	}
	fgaMappings := parseFgaMappings(settings.FgaMappings)

	req := map[string]any{
		"tenantId": tenantID,
		"settings": map[string]any{
			"idpMetadataUrl":   settings.IdpMetadataURL,
			"entityId":         settings.IdpEntityID,
			"roleMappings":     mappings,
			"attributeMapping": settings.AttributeMapping,
			"spACSUrl":         settings.SpACSUrl,
			"spEntityId":       settings.SpEntityID,
			"defaultSSORoles":  settings.DefaultSSORoles,
			"groupsPriority":   settings.GroupsPriority,
			// always sent: the server takes the settings object as a full replacement, so omitting the
			// flag on an update would silently turn request signing back on
			"disableSignRequest": settings.DisableSignRequest,
		},
		"redirectUrl": redirectURL,
		"domains":     domains,
	}
	if len(ssoID) > 0 {
		req["ssoId"] = ssoID
	}
	if settings.IgnoreDomainVerification {
		req["ignoreDomainVerification"] = true
	}
	if len(fgaMappings) > 0 {
		req["settings"].(map[string]any)["fgaMappings"] = fgaMappings
	}
	if settings.ConfigFGATenantIDResourcePrefix != "" {
		req["settings"].(map[string]any)["configFGATenantIDResourcePrefix"] = settings.ConfigFGATenantIDResourcePrefix
	}
	if settings.ConfigFGATenantIDResourceSuffix != "" {
		req["settings"].(map[string]any)["configFGATenantIDResourceSuffix"] = settings.ConfigFGATenantIDResourceSuffix
	}
	if settings.AuthenticationOnly != nil {
		// Deliberately unlike disableSignRequest above, which is sent unconditionally because it is a
		// plain bool the server cannot tell apart from "not set". authenticationOnly is optional on the
		// wire, so the server keeps the stored classification for a request that omits it - that
		// field-level exception is what stops an ordinary settings save from silently putting a
		// verification connection back in the business of creating users. Send false to clear it.
		req["settings"].(map[string]any)["authenticationOnly"] = *settings.AuthenticationOnly
	}
	if settings.JITDisabled != nil {
		// Optional on the wire like authenticationOnly: omitting it keeps the stored value.
		req["settings"].(map[string]any)["jitDisabled"] = *settings.JITDisabled
	}
	addSAMLAcceptedAudiences(req["settings"].(map[string]any), settings.AcceptedAudiences)
	addSAMLSingleLogoutSettings(req["settings"].(map[string]any), settings.SingleLogoutEnabled, settings.IdpSingleLogoutURL)
	if clearsDefaultSSORoles(settings.DefaultSSORoles) {
		req["settings"].(map[string]any)["replaceDefaultSSORoles"] = true
	}
	addDefaultFgaRelations(req["settings"].(map[string]any), settings.DefaultFgaRelations)
	_, err := s.client.DoPostRequest(ctx, api.Routes.ManagementSSOSAMLSettingsByMetadata(), req, nil, "")
	return err
}

// addSAMLAcceptedAudiences sends the accepted audiences only when the caller set them. The server keeps the
// stored values for an empty or omitted list, so a non-nil slice, an empty one included, goes with
// replaceAcceptedAudiences to replace them. nil sends neither field, which keeps the stored values and
// stays accepted by a server that predates the flag.
func addSAMLAcceptedAudiences(settings map[string]any, acceptedAudiences []string) {
	if acceptedAudiences == nil {
		return
	}
	settings["acceptedAudiences"] = acceptedAudiences
	settings["replaceAcceptedAudiences"] = true
}

// addSAMLSingleLogoutSettings sends the single logout settings only when they are set. Both are optional
// on the wire like authenticationOnly: omitting one keeps the stored value.
func addSAMLSingleLogoutSettings(settings map[string]any, singleLogoutEnabled *bool, idpSingleLogoutURL *string) {
	if singleLogoutEnabled != nil {
		settings["singleLogoutEnabled"] = *singleLogoutEnabled
	}
	if idpSingleLogoutURL != nil {
		settings["idpSingleLogoutUrl"] = *idpSingleLogoutURL
	}
}

func (s *sso) ConfigureSSORedirectURL(ctx context.Context, tenantID string, samlRedirectURL *string, oauthRedirectURL *string, ssoID string) error {
	if tenantID == "" {
		return utils.NewInvalidArgumentError("tenantID")
	}

	if samlRedirectURL == nil && oauthRedirectURL == nil {
		return utils.NewInvalidArgumentError("samlRedirectURL or oauthRedirectURL")
	}
	req := map[string]any{
		"tenantId": tenantID,
	}
	if samlRedirectURL != nil {
		req["samlRedirectUrl"] = *samlRedirectURL
	}
	if oauthRedirectURL != nil {
		req["oauthRedirectUrl"] = *oauthRedirectURL
	}
	if len(ssoID) > 0 {
		req["ssoId"] = ssoID
	}

	_, err := s.client.DoPostRequest(ctx, api.Routes.ManagementSSORedirectURL(), req, nil, "")
	return err
}

func (s *sso) ConfigureOIDCSettings(ctx context.Context, tenantID string, settings *descope.SSOOIDCSettings, domains []string, ssoID string) error {
	if tenantID == "" {
		return utils.NewInvalidArgumentError("tenantID")
	}

	if settings == nil {
		return utils.NewInvalidArgumentError("settings")
	}

	// the settings struct is marshaled as is, so the flags ride along in a wrapper rather than
	// becoming public fields callers could set on their own
	reqSettings := struct {
		*descope.SSOOIDCSettings
		ReplaceDefaultSSORoles     bool `json:"replaceDefaultSSORoles,omitempty"`
		ReplaceDefaultFgaRelations bool `json:"replaceDefaultFgaRelations,omitempty"`
	}{settings, clearsDefaultSSORoles(settings.DefaultSSORoles), clearsDefaultFgaRelations(settings.DefaultFgaRelations)}
	req := map[string]any{
		"tenantId": tenantID,
		"settings": reqSettings,
		"domains":  domains,
	}
	if len(ssoID) > 0 {
		req["ssoId"] = ssoID
	}
	if settings.IgnoreDomainVerification {
		req["ignoreDomainVerification"] = true
	}

	_, err := s.client.DoPostRequest(ctx, api.Routes.ManagementSSOOIDCSettings(), req, nil, "")
	return err
}

// * Deprecated (use LoadSettings() instead) *//
func (s *sso) GetSettings(ctx context.Context, tenantID string) (*descope.SSOSettingsResponse, error) {
	if tenantID == "" {
		return nil, utils.NewInvalidArgumentError("tenantID")
	}
	req := &api.HTTPRequest{
		QueryParams: map[string]string{"tenantId": tenantID},
	}
	res, err := s.client.DoGetRequest(ctx, api.Routes.ManagementSSOSettings(), req, "")
	if err != nil {
		return nil, err
	}
	return unmarshalSSOSettingsResponse(res)
}

func (s *sso) NewSettings(ctx context.Context, tenantID string, ssoID string, displayName string) (*descope.SSOTenantSettingsResponse, error) {
	if tenantID == "" {
		return nil, utils.NewInvalidArgumentError("tenantID")
	}

	if displayName == "" {
		return nil, utils.NewInvalidArgumentError("displayName")
	}

	req := map[string]any{
		"tenantId":    tenantID,
		"ssoId":       ssoID,
		"displayName": displayName,
	}
	res, err := s.client.DoPostRequest(ctx, api.Routes.ManagementNewSSOSettings(), req, nil, "")
	if err != nil {
		return nil, err
	}
	return unmarshalSSOTenantSettingsResponse(res)
}

func (s *sso) DeleteSettings(ctx context.Context, tenantID string, ssoID string) error {
	if tenantID == "" {
		return utils.NewInvalidArgumentError("tenantID")
	}
	req := &api.HTTPRequest{
		QueryParams: map[string]string{"tenantId": tenantID},
	}
	if len(ssoID) > 0 {
		req.QueryParams["ssoId"] = ssoID
	}
	_, err := s.client.DoDeleteRequest(ctx, api.Routes.ManagementSSOSettings(), req, "")
	if err != nil {
		return err
	}
	return nil
}

func (s *sso) ConfigureAuthType(ctx context.Context, tenantID string, authType descope.SSOAuthType, ssoID string) error {
	if tenantID == "" {
		return utils.NewInvalidArgumentError("tenantID")
	}

	if authType == "" {
		return utils.NewInvalidArgumentError("authType")
	}

	req := map[string]any{
		"tenantId": tenantID,
		"authType": authType,
	}
	if len(ssoID) > 0 {
		req["ssoId"] = ssoID
	}

	_, err := s.client.DoPostRequest(ctx, api.Routes.ManagementSSOAuthType(), req, nil, "")
	return err
}

// * Deprecated (use ConfigureSAMLSettings() instead) *//
func (s *sso) ConfigureSettings(ctx context.Context, tenantID, idpURL, idpCert, entityID, redirectURL string, domains []string) error {
	if tenantID == "" {
		return utils.NewInvalidArgumentError("tenantID")
	}
	if idpURL == "" {
		return utils.NewInvalidArgumentError("idpURL")
	}
	if idpCert == "" {
		return utils.NewInvalidArgumentError("idpCert")
	}
	if entityID == "" {
		return utils.NewInvalidArgumentError("entityID")
	}
	req := map[string]any{
		"tenantId":    tenantID,
		"idpURL":      idpURL,
		"idpCert":     idpCert,
		"entityId":    entityID,
		"redirectURL": redirectURL,
		"domains":     domains,
	}
	_, err := s.client.DoPostRequest(ctx, api.Routes.ManagementSSOSettings(), req, nil, "")
	return err
}

// * Deprecated (use ConfigureSAMLSettingsByMetadata() instead) *//
func (s *sso) ConfigureMetadata(ctx context.Context, tenantID, idpMetadataURL, redirectURL string, domains []string) error {
	if tenantID == "" {
		return utils.NewInvalidArgumentError("tenantID")
	}
	if idpMetadataURL == "" {
		return utils.NewInvalidArgumentError("idpMetadataURL")
	}
	req := map[string]any{
		"tenantId":       tenantID,
		"idpMetadataURL": idpMetadataURL,
		"redirectURL":    redirectURL,
		"domains":        domains,
	}
	_, err := s.client.DoPostRequest(ctx, api.Routes.ManagementSSOMetadata(), req, nil, "")
	return err
}

// * Deprecated (use ConfigureSAMLSettings() or ConfigureSAMLSettingsByMetadata() instead) *//
func (s *sso) ConfigureMapping(ctx context.Context, tenantID string, roleMappings []*descope.RoleMapping, attributeMapping *descope.AttributeMapping) error {
	if tenantID == "" {
		return utils.NewInvalidArgumentError("tenantID")
	}
	mappings := []map[string]any{}
	for i := range roleMappings {
		mappings = append(mappings, map[string]any{
			"groups":   roleMappings[i].Groups,
			"roleName": roleMappings[i].Role,
		})
	}
	req := map[string]any{
		"tenantId":         tenantID,
		"roleMappings":     mappings,
		"attributeMapping": attributeMapping,
	}
	_, err := s.client.DoPostRequest(ctx, api.Routes.ManagementSSOMapping(), req, nil, "")
	return err
}

func unmarshalSSOSettingsResponse(res *api.HTTPResponse) (*descope.SSOSettingsResponse, error) {
	var ssoSettingsRes *descope.SSOSettingsResponse
	err := utils.Unmarshal([]byte(res.BodyStr), &ssoSettingsRes)
	if err != nil {
		return nil, err
	}
	return ssoSettingsRes, err
}

func unmarshalSSOTenantSettingsResponse(res *api.HTTPResponse) (*descope.SSOTenantSettingsResponse, error) {
	var ssoSettingsRes *descope.SSOTenantSettingsResponse
	err := utils.Unmarshal([]byte(res.BodyStr), &ssoSettingsRes)
	if err != nil {
		return nil, err
	}
	return ssoSettingsRes, err
}

func unmarshalSSOTenantAllSettingsResponse(res *api.HTTPResponse) ([]*descope.SSOTenantSettingsResponse, error) {
	var ssoAllSettingsRes *descope.SSOTenantAllSettingsResponse
	err := utils.Unmarshal([]byte(res.BodyStr), &ssoAllSettingsRes)
	if err != nil {
		return nil, err
	}
	return ssoAllSettingsRes.SSOSettings, err
}

// clearsDefaultSSORoles reports whether the caller asked to clear the stored default SSO roles, which
// is a non-nil empty slice. The server cannot tell an empty list from an omitted one, so clearing
// needs replaceDefaultSSORoles. It is sent only in this case and never as false, so a server that
// predates the flag still accepts every other request.
func clearsDefaultSSORoles(roles []string) bool {
	return roles != nil && len(roles) == 0
}

// clearsDefaultFgaRelations is clearsDefaultSSORoles for the default FGA relations.
func clearsDefaultFgaRelations(relations []*descope.FGAGroupMappingRelation) bool {
	return relations != nil && len(relations) == 0
}

// addDefaultFgaRelations sends the default FGA relations only when the caller set them, with
// replaceDefaultFgaRelations when the slice is empty so it clears the stored ones.
func addDefaultFgaRelations(target map[string]any, relations []*descope.FGAGroupMappingRelation) {
	if relations == nil {
		return
	}
	target["defaultFgaRelations"] = relations
	if clearsDefaultFgaRelations(relations) {
		target["replaceDefaultFgaRelations"] = true
	}
}

func parseFgaMappings(fgaMappings map[string]*descope.FGAGroupMapping) map[string]any {
	res := map[string]any{}
	for g, groupMappings := range fgaMappings {
		relations := []map[string]any{}
		for _, relation := range groupMappings.Relations {
			relations = append(relations, map[string]any{
				"resource":           relation.Resource,
				"relationDefinition": relation.RelationDefinition,
				"namespace":          relation.Namespace,
			})
		}
		if len(relations) > 0 {
			res[g] = map[string]any{
				"relations": relations,
			}
		}
	}
	return res
}

func (s *sso) RecalculateSSOMappings(ctx context.Context, tenantID string, ssoID string) error {
	if tenantID == "" {
		return utils.NewInvalidArgumentError("tenantID")
	}

	req := map[string]any{
		"tenantId": tenantID,
	}

	if len(ssoID) > 0 {
		req["ssoId"] = ssoID
	}

	_, err := s.client.DoPostRequest(ctx, api.Routes.ManagementSSORecalculateMappings(), req, nil, "")

	return err
}

func (s *sso) ConfigureXAASettings(ctx context.Context, tenantID string, settings *descope.SSOXAASettings, ssoID string) error {
	if tenantID == "" {
		return utils.NewInvalidArgumentError("tenantID")
	}

	if settings == nil {
		return utils.NewInvalidArgumentError("settings")
	}

	mappings := []map[string]any{}
	for i := range settings.RoleMappings {
		mappings = append(mappings, map[string]any{
			"groups":   settings.RoleMappings[i].Groups,
			"roleName": settings.RoleMappings[i].Role,
		})
	}

	req := map[string]any{
		"tenantId":             tenantID,
		"enabled":              settings.Enabled,
		"settings":             settings.Settings,
		"roleMappings":         mappings,
		"defaultSSORoles":      settings.DefaultSSORoles,
		"groupsPriority":       settings.GroupsPriority,
		"groupPriorityEnabled": settings.GroupPriorityEnabled,
		"allowOverrideRoles":   settings.AllowOverrideRoles,
	}
	if len(ssoID) > 0 {
		req["ssoId"] = ssoID
	}
	fgaMappings := parseFgaMappings(settings.FgaMappings)
	if len(fgaMappings) > 0 {
		req["fgaMappings"] = fgaMappings
	}
	addDefaultFgaRelations(req, settings.DefaultFgaRelations)
	if settings.ProviderID != "" {
		req["providerID"] = settings.ProviderID
	}
	if settings.AuthenticationOnly != nil {
		// Optional on the wire, so a request that omits it keeps the stored classification. Send false
		// to clear it. Same handling as the SAML and OIDC saves, and setting it here classifies the
		// whole configuration, not only its Cross-App Access row.
		req["authenticationOnly"] = *settings.AuthenticationOnly
	}

	_, err := s.client.DoPostRequest(ctx, api.Routes.ManagementXAASettings(), req, nil, "")
	return err
}

func (s *sso) LoadXAASettings(ctx context.Context, tenantID string, ssoID string) (*descope.SSOXAASettingsResponse, error) {
	if tenantID == "" {
		return nil, utils.NewInvalidArgumentError("tenantID")
	}

	req := &api.HTTPRequest{
		QueryParams: map[string]string{"tenantId": tenantID},
	}
	if len(ssoID) > 0 {
		req.QueryParams["ssoId"] = ssoID
	}
	res, err := s.client.DoGetRequest(ctx, api.Routes.ManagementXAASettings(), req, "")
	if err != nil {
		return nil, err
	}
	return unmarshalXAASettingsResponse(res)
}

func (s *sso) LoadAllXAASettings(ctx context.Context, tenantID string) ([]*descope.SSOXAASettingsResponse, error) {
	if tenantID == "" {
		return nil, utils.NewInvalidArgumentError("tenantID")
	}

	req := &api.HTTPRequest{
		QueryParams: map[string]string{"tenantId": tenantID},
	}
	res, err := s.client.DoGetRequest(ctx, api.Routes.ManagementXAALoadAllSettings(), req, "")
	if err != nil {
		return nil, err
	}
	return unmarshalXAAAllSettingsResponse(res)
}

func (s *sso) DeleteXAASettings(ctx context.Context, tenantID string, ssoID string) error {
	if tenantID == "" {
		return utils.NewInvalidArgumentError("tenantID")
	}
	req := &api.HTTPRequest{
		QueryParams: map[string]string{"tenantId": tenantID},
	}
	if len(ssoID) > 0 {
		req.QueryParams["ssoId"] = ssoID
	}
	_, err := s.client.DoDeleteRequest(ctx, api.Routes.ManagementXAASettings(), req, "")
	return err
}

func unmarshalXAASettingsResponse(res *api.HTTPResponse) (*descope.SSOXAASettingsResponse, error) {
	var xaaSettingsRes *descope.SSOXAASettingsResponse
	err := utils.Unmarshal([]byte(res.BodyStr), &xaaSettingsRes)
	if err != nil {
		return nil, err
	}
	return xaaSettingsRes, err
}

func unmarshalXAAAllSettingsResponse(res *api.HTTPResponse) ([]*descope.SSOXAASettingsResponse, error) {
	var xaaAllSettingsRes *descope.SSOXAAAllSettingsResponse
	err := utils.Unmarshal([]byte(res.BodyStr), &xaaAllSettingsRes)
	if err != nil {
		return nil, err
	}
	return xaaAllSettingsRes.XAASettings, err
}
