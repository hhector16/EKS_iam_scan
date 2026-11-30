package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/iam"
)

type PolicyResult struct {
	PolicyName  string          `json:"policy_name"`
	PolicyID    string          `json:"policy_id"`
	ARN         string          `json:"arn"`
	Path        string          `json:"path"`
	Scope       string          `json:"scope"`
	Description string          `json:"description"`
	Version     string          `json:"version"`
	Document    json.RawMessage `json:"document"`
}

func getPolicyScope(arn string) string {
	if len(arn) == 0 {
		return "Unknown"
	}

	// Las políticas AWS-managed usan el path /aws-service-role/
	// u otros paths bajo /aws/ y tienen cuenta 123456789012.
	if len(arn) > 0 &&
		(arn[:20] == "arn:aws:iam::aws:policy") {
		return "AWS"
	}

	return "Local"
}

func main() {
	ctx := context.Background()

	// Cargar credenciales AWS
	cfg, err := config.LoadDefaultConfig(ctx)
	if err != nil {
		log.Fatal(err)
	}

	client := iam.NewFromConfig(cfg)

	var results []PolicyResult

	// Obtener todas las políticas (AWS managed + Customer managed)
	paginator := iam.NewListPoliciesPaginator(
		client,
		&iam.ListPoliciesInput{
			Scope: "All",
		},
	)

	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)
		if err != nil {
			log.Fatal(err)
		}

		for _, policy := range page.Policies {
			if policy.Arn == nil || policy.DefaultVersionId == nil {
				continue
			}

			// Obtener documento de la versión por defecto
			version, err := client.GetPolicyVersion(
				ctx,
				&iam.GetPolicyVersionInput{
					PolicyArn: policy.Arn,
					VersionId: policy.DefaultVersionId,
				},
			)

			if err != nil {
				log.Printf("Error obteniendo %s: %v",
					aws.ToString(policy.PolicyName), err)
				continue
			}

			var document json.RawMessage

			if version.PolicyVersion != nil &&
				version.PolicyVersion.Document != nil {

				doc := aws.ToString(version.PolicyVersion.Document)

				// El documento se entrega URL-encoded.
				// El SDK puede devolverlo ya decodificado.
				if err := json.Unmarshal([]byte(doc), &document); err != nil {
					log.Printf("Documento JSON no válido para %s: %v",
						aws.ToString(policy.PolicyName), err)
					continue
				}
			}

			result := PolicyResult{
				PolicyName:  aws.ToString(policy.PolicyName),
				PolicyID:    aws.ToString(policy.PolicyId),
				ARN:         aws.ToString(policy.Arn),
				Path:        aws.ToString(policy.Path),
				Scope:       getPolicyScope(aws.ToString(policy.Arn)),
				Description: aws.ToString(policy.Description),
				Version:     aws.ToString(policy.DefaultVersionId),
				Document:    document,
			}

			results = append(results, result)
		}
	}

	// Exportar a JSON
	output, err := json.MarshalIndent(results, "", "  ")
	if err != nil {
		log.Fatal(err)
	}

	if err := os.WriteFile("iam-policies.json", output, 0644); err != nil {
		log.Fatal(err)
	}

	fmt.Printf("Total de políticas obtenidas: %d\n", len(results))
	fmt.Println("Resultado guardado en iam-policies.json")
}
