import pytest
import torch

from sentinel.tpad.decoder import EdgeRelationDecoder, NodeFeatureDecoder


@pytest.fixture
def decoder():
    return NodeFeatureDecoder(
        latent_dim=5,
        node_feature_dim=9,
        hidden_dim=8,
        dropout=0.0,
    )


def test_node_decoder_reconstructs_expected_feature_shape(decoder):
    embeddings = torch.randn(4, 5)

    reconstructed = decoder(embeddings)

    assert reconstructed.shape == (4, 9)
    assert torch.isfinite(reconstructed).all()


def test_node_decoder_supports_empty_graph(decoder):
    embeddings = torch.empty((0, 5))

    reconstructed = decoder(embeddings)

    assert reconstructed.shape == (0, 9)


def test_node_decoder_supports_backpropagation(decoder):
    embeddings = torch.randn(4, 5, requires_grad=True)

    reconstructed = decoder(embeddings)
    reconstructed.square().mean().backward()

    assert embeddings.grad is not None
    assert torch.isfinite(embeddings.grad).all()
    assert all(parameter.grad is not None for parameter in decoder.parameters())


def test_node_decoder_rejects_wrong_rank(decoder):
    with pytest.raises(ValueError, match=r"\[N, latent_dim\]"):
        decoder(torch.randn(5))


def test_node_decoder_rejects_wrong_latent_dimension(decoder):
    with pytest.raises(ValueError, match="latent feature dimension"):
        decoder(torch.randn(4, 6))


def test_node_decoder_rejects_nonfinite_embeddings(decoder):
    embeddings = torch.randn(4, 5)
    embeddings[0, 0] = float("nan")

    with pytest.raises(ValueError, match="must be finite"):
        decoder(embeddings)


def test_node_decoder_rejects_nonfloating_embeddings(decoder):
    with pytest.raises(ValueError, match="floating point"):
        decoder(torch.ones((4, 5), dtype=torch.long))


def test_node_decoder_validates_configuration():
    with pytest.raises(ValueError, match="dimensions must be positive"):
        NodeFeatureDecoder(0, 9)

    with pytest.raises(ValueError, match="dropout"):
        NodeFeatureDecoder(5, 9, dropout=1.0)


@pytest.fixture
def relation_decoder():
    return EdgeRelationDecoder(
        latent_dim=5,
        num_relations=12,
        hidden_dim=8,
        dropout=0.0,
    )


def test_edge_relation_decoder_returns_one_logit_row_per_candidate(relation_decoder):
    embeddings = torch.randn(4, 5)
    edge_index = torch.tensor([[0, 1, 2], [1, 2, 3]], dtype=torch.long)

    logits = relation_decoder(embeddings, edge_index)

    assert logits.shape == (3, 12)
    assert torch.isfinite(logits).all()


def test_edge_relation_decoder_supports_no_candidate_edges(relation_decoder):
    embeddings = torch.randn(3, 5)
    edge_index = torch.empty((2, 0), dtype=torch.long)

    logits = relation_decoder(embeddings, edge_index)

    assert logits.shape == (0, 12)


def test_edge_relation_decoder_preserves_edge_direction(relation_decoder):
    relation_decoder.eval()
    embeddings = torch.randn(3, 5)
    edge_index = torch.tensor([[0, 1], [1, 2]], dtype=torch.long)

    forward_logits = relation_decoder(embeddings, edge_index)
    reverse_logits = relation_decoder(embeddings, edge_index.flip(0))

    assert not torch.allclose(forward_logits, reverse_logits)


def test_edge_relation_decoder_supports_backpropagation(relation_decoder):
    embeddings = torch.randn(4, 5, requires_grad=True)
    edge_index = torch.tensor([[0, 1], [1, 2]], dtype=torch.long)

    logits = relation_decoder(embeddings, edge_index)
    logits.square().mean().backward()

    assert embeddings.grad is not None
    assert torch.isfinite(embeddings.grad).all()
    assert all(parameter.grad is not None for parameter in relation_decoder.parameters())


def test_edge_relation_decoder_rejects_invalid_edge_index(relation_decoder):
    embeddings = torch.randn(3, 5)
    edge_index = torch.tensor([[0], [3]], dtype=torch.long)

    with pytest.raises(ValueError, match="unknown node"):
        relation_decoder(embeddings, edge_index)


def test_edge_relation_decoder_rejects_wrong_edge_index_shape(relation_decoder):
    with pytest.raises(ValueError, match=r"\[2, E\]"):
        relation_decoder(torch.randn(3, 5), torch.tensor([0, 1]))


def test_edge_relation_decoder_rejects_non_long_indices(relation_decoder):
    edge_index = torch.tensor([[0], [1]], dtype=torch.int32)

    with pytest.raises(ValueError, match="torch.long"):
        relation_decoder(torch.randn(3, 5), edge_index)


def test_edge_relation_decoder_rejects_nonfinite_embeddings(relation_decoder):
    embeddings = torch.randn(3, 5)
    embeddings[0, 0] = float("inf")
    edge_index = torch.tensor([[0], [1]], dtype=torch.long)

    with pytest.raises(ValueError, match="must be finite"):
        relation_decoder(embeddings, edge_index)


def test_edge_relation_decoder_validates_configuration():
    with pytest.raises(ValueError, match="dimensions must be positive"):
        EdgeRelationDecoder(5, 0)

    with pytest.raises(ValueError, match="dropout"):
        EdgeRelationDecoder(5, 12, dropout=1.0)

