use std::time::Duration;

use bon::Builder;
use color_eyre::eyre::eyre;
use cynic::{GraphQlResponse, Id, MutationBuilder};

use super::{schema::github_schema as schema, types::GitObjectId};
use crate::github::{GitHubError, client::GitHub};

/// See <https://docs.github.com/graphql/reference/input-objects#createrefinput>.
#[derive(Builder, cynic::QueryVariables)]
pub struct CreateRefVariables<'a> {
    /// A unique identifier for the client performing the mutation.
    client_mutation_id: Option<String>,

    /// The fully qualified name of the new Ref (ie: `refs/heads/my_new_branch`).
    name: &'a str,

    /// The `GitObjectID` that the new Ref shall target. Must point to a commit.
    #[builder(into)]
    oid: GitObjectId,

    /// The Node ID of the Repository to create the Ref in.
    repository_id: &'a cynic::Id,
}

#[derive(cynic::QueryFragment)]
#[cynic(graphql_type = "Mutation", variables = "CreateRefVariables")]
pub struct CreateRef {
    #[arguments(input: { clientMutationId: $client_mutation_id, name: $name, oid: $oid, repositoryId: $repository_id })]
    pub create_ref: Option<CreateRefPayload>,
}

/// <https://docs.github.com/graphql/reference/mutations#createref>
#[derive(cynic::QueryFragment)]
pub struct CreateRefPayload {
    #[cynic(rename = "ref")]
    pub ref_: Option<Ref>,
}

/// <https://docs.github.com/graphql/reference/objects#ref>
#[derive(cynic::QueryFragment)]
pub struct Ref {
    pub id: cynic::Id,
    pub name: String,
    pub target: Option<GitObject>,
}

/// <https://docs.github.com/graphql/reference/interfaces#gitobject>
#[derive(cynic::QueryFragment)]
pub struct GitObject {
    pub oid: GitObjectId,
}

impl From<GitObject> for GitObjectId {
    #[inline]
    fn from(object: GitObject) -> Self {
        object.oid
    }
}

impl GitHub {
    pub async fn create_branch(
        &self,
        fork_id: &Id,
        branch_name: &str,
        oid: GitObjectId,
    ) -> Result<Ref, GitHubError> {
        let ref_name = format!("refs/heads/{branch_name}");
        let operation = CreateRef::build(
            CreateRefVariables::builder()
                .name(&ref_name)
                .oid(oid)
                .repository_id(fork_id)
                .build(),
        );

        // A newly merged upstream commit may not yet be visible to the fork.
        // Keep the original target even if upstream advances during the wait.
        let sha = operation.variables.oid.as_str();
        let mut delays = [2, 5, 10].into_iter();
        loop {
            let GraphQlResponse { data, errors } = self.run_graphql_with_retry(&operation).await?;
            if let Some(branch) = data.and_then(|data| data.create_ref?.ref_) {
                return Ok(branch);
            }
            if let Some([error]) = errors.as_deref()
                && error.message == "Ref cannot be created."
                && let Some(delay_secs) = delays.next()
            {
                tracing::warn!(
                    branch_name,
                    sha,
                    delay_secs,
                    "Retrying GitHub branch creation"
                );
                tokio::time::sleep(Duration::from_secs(delay_secs)).await;
                continue;
            }
            return Err(GitHubError::graphql_errors(
                eyre!("failed to create branch {branch_name} at {sha}"),
                errors,
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use cynic::{Id, MutationBuilder};
    use futures_util::future::BoxFuture;
    use http::Extensions;
    use indoc::indoc;
    use reqwest::{Client, Request, Response};
    use reqwest_middleware::{ClientBuilder, Next};
    use tokio::time::Instant;

    use super::{CreateRef, CreateRefVariables, GitHub};
    use crate::github::Repository;

    const REJECTED: &str =
        r#"{"data":{"createRef":null},"errors":[{"message":"Ref cannot be created."}]}"#;
    const CREATED: &str =
        r#"{"data":{"createRef":{"ref":{"id":"R","name":"test","target":{"oid":"abc"}}}}}"#;

    fn responses(
        replies: &'static [&'static str],
    ) -> impl for<'a> Fn(
        Request,
        &'a mut Extensions,
        Next<'a>,
    ) -> BoxFuture<'a, reqwest_middleware::Result<Response>> {
        let index = AtomicUsize::new(0);
        let start = Instant::now();
        move |request, _, _| {
            let attempt = index.fetch_add(1, Ordering::Relaxed);
            assert_eq!(start.elapsed().as_secs(), [0, 2, 7, 17][attempt]);
            let body: serde_json::Value =
                serde_json::from_slice(request.body().unwrap().as_bytes().unwrap()).unwrap();
            let variables = &body["variables"];
            assert_eq!(variables["name"], "refs/heads/test");
            assert_eq!(variables["repositoryId"], "fork");
            assert_eq!(variables["oid"], "abc");
            Box::pin(async move { Ok(http::Response::new(replies[attempt]).into()) })
        }
    }

    fn client(replies: &'static [&'static str]) -> GitHub {
        GitHub {
            http: ClientBuilder::new(Client::new())
                .with(responses(replies))
                .build(),
            repository: Repository::new("owner", "repo"),
            reference: "main".into(),
            fork_repository: None,
        }
    }

    #[tokio::test(start_paused = true)]
    async fn retries_the_same_ref_until_it_is_created() {
        let branch = client(&[REJECTED, REJECTED, REJECTED, CREATED])
            .create_branch(&Id::new("fork"), "test", "abc".into())
            .await
            .unwrap();
        assert_eq!(branch.target.unwrap().oid.as_str(), "abc");
    }

    #[tokio::test(start_paused = true)]
    async fn stops_after_three_retries_and_reports_the_target() {
        let error = client(&[REJECTED; 4])
            .create_branch(&Id::new("fork"), "test", "abc".into())
            .await
            .err()
            .unwrap();
        let message = format!("{error:#}");
        assert!(message.contains("Ref cannot be created."), "{message}");
        assert!(
            message.contains("failed to create branch test at abc"),
            "{message}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn does_not_retry_other_ref_errors() {
        let error = client(&[r#"{"errors":[{"message":"Reference already exists"}]}"#])
            .create_branch(&Id::new("fork"), "test", "abc".into())
            .await
            .err()
            .unwrap();
        assert!(error.to_string().contains("Reference already exists"));
    }

    #[test]
    fn create_ref_output() {
        const CREATE_REF_MUTATION: &str = indoc! {"
            mutation CreateRef($clientMutationId: String, $name: String!, $oid: GitObjectID!, $repositoryId: ID!) {
              createRef(input: {clientMutationId: $clientMutationId, name: $name, oid: $oid, repositoryId: $repositoryId}) {
                ref {
                  id
                  name
                  target {
                    oid
                  }
                }
              }
            }
        "};

        let id = Id::new("");
        let operation = CreateRef::build(
            CreateRefVariables::builder()
                .name("")
                .oid("")
                .repository_id(&id)
                .build(),
        );

        assert_eq!(operation.query, CREATE_REF_MUTATION);
    }
}
