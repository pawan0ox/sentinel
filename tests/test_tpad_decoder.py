import pytest
import torch

from sentinel.tpad.decoder import NodeFeatureDecoder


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
