package mgmt

import (
	"context"
	"net/url"
	"path"

	"github.com/descope/go-sdk/descope"
	"github.com/descope/go-sdk/descope/api"
	"github.com/descope/go-sdk/descope/internal/utils"
	"github.com/descope/go-sdk/descope/sdk"
)

type project struct {
	managementBase
}

var _ sdk.Project = &project{}

type updateProjectBody struct {
	Name string `json:"name"`
}

type setProjectTagsBody struct {
	Tags []string `json:"tags"`
}

type cloneProjectBody struct {
	Name        string   `json:"name"`
	Environment string   `json:"environment"`
	Tags        []string `json:"tags"`
}

func (p *project) Clone(ctx context.Context, name string, environment descope.ProjectEnvironment, tags []string) (*descope.CloneProjectResponse, error) {
	body := cloneProjectBody{Name: name, Environment: string(environment), Tags: tags}
	res, err := p.client.DoPostRequest(ctx, api.Routes.ManagementProjectClone(), body, nil, "")
	if err != nil {
		return nil, err
	}
	return unmarshalNewProjectResponseResponse(res)
}

func (p *project) UpdateName(ctx context.Context, name string) error {
	body := updateProjectBody{Name: name}
	_, err := p.client.DoPostRequest(ctx, api.Routes.ManagementProjectUpdateName(), body, nil, "")
	return err
}

func (p *project) UpdateTags(ctx context.Context, tags []string) error {
	body := setProjectTagsBody{Tags: tags}
	_, err := p.client.DoPostRequest(ctx, api.Routes.ManagementProjectUpdateTags(), body, nil, "")
	return err
}

func (p *project) Delete(ctx context.Context) error {
	_, err := p.client.DoPostRequest(ctx, api.Routes.ManagementProjectDelete(), nil, nil, "")
	return err
}

func (p *project) ListProjects(ctx context.Context) ([]*descope.Project, error) {
	res, err := p.client.DoPostRequest(ctx, api.Routes.ManagementProjectsList(), nil, nil, "")
	if err != nil {
		return nil, err
	}
	var response struct {
		Projects []*descope.Project `json:"projects"`
	}
	if err := utils.Unmarshal([]byte(res.BodyStr), &response); err != nil {
		return nil, err // notest
	}
	return response.Projects, nil
}

func (p *project) ExportSnapshot(ctx context.Context, req *descope.ExportSnapshotRequest) (*descope.ExportSnapshotResponse, error) {
	body := map[string]any{}
	if req == nil {
		req = &descope.ExportSnapshotRequest{} // notest
	}
	if req.Format != "" {
		body["format"] = req.Format
	}
	res, err := p.client.DoPostRequest(ctx, api.Routes.ManagementProjectExportSnapshot(), body, nil, "")
	if err != nil {
		return nil, err
	}
	var export descope.ExportSnapshotResponse
	if err := utils.Unmarshal([]byte(res.BodyStr), &export); err != nil {
		return nil, err // notest
	}
	return &export, nil
}

func validateSnapshotExcludes(req *descope.ImportSnapshotRequest) error {
	for _, ex := range req.Excludes {
		switch ex {
		case descope.SnapshotExcludeLists:
			// valid
		default:
			return descope.ErrInvalidArguments.WithMessage("The excludes argument contains an unknown value: %q", string(ex))
		}
	}
	return nil
}

func (p *project) ImportSnapshot(ctx context.Context, req *descope.ImportSnapshotRequest) error {
	if err := validateSnapshotExcludes(req); err != nil {
		return err
	}
	_, err := p.client.DoPostRequest(ctx, api.Routes.ManagementProjectImportSnapshot(), req, nil, "")
	return err
}

func (p *project) ImportSnapshotAsync(ctx context.Context, req *descope.ImportSnapshotRequest) (*descope.ImportSnapshotAsyncResponse, error) {
	if err := validateSnapshotExcludes(req); err != nil {
		return nil, err
	}
	res, err := p.client.DoPostRequest(ctx, api.Routes.ManagementProjectImportSnapshotAsync(), req, nil, "")
	if err != nil {
		return nil, err
	}
	var started descope.ImportSnapshotAsyncResponse
	if err := utils.Unmarshal([]byte(res.BodyStr), &started); err != nil {
		return nil, err // notest
	}
	return &started, nil
}

func (p *project) GetImportSnapshotProcess(ctx context.Context, importID string) (*descope.ImportSnapshotProcess, error) {
	if importID == "" {
		return nil, utils.NewInvalidArgumentError("importID")
	}
	var process descope.ImportSnapshotProcess
	uri := path.Join(api.Routes.ManagementProjectImportSnapshotAsync(), url.PathEscape(importID))
	if _, err := p.client.DoGetRequest(ctx, uri, &api.HTTPRequest{ResBodyObj: &process}, ""); err != nil {
		return nil, err
	}
	return &process, nil
}

func (p *project) ValidateSnapshot(ctx context.Context, req *descope.ValidateSnapshotRequest) (*descope.ValidateSnapshotResponse, error) {
	res, err := p.client.DoPostRequest(ctx, api.Routes.ManagementProjectValidateSnapshot(), req, nil, "")
	if err != nil {
		return nil, err
	}
	var validation descope.ValidateSnapshotResponse
	if err := utils.Unmarshal([]byte(res.BodyStr), &validation); err != nil {
		return nil, err // notest
	}
	return &validation, nil
}

func unmarshalNewProjectResponseResponse(res *api.HTTPResponse) (*descope.CloneProjectResponse, error) {
	var newProjectRes *descope.CloneProjectResponse
	err := utils.Unmarshal([]byte(res.BodyStr), &newProjectRes)
	if err != nil {
		return nil, err
	}
	return newProjectRes, err
}
