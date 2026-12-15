import pytest
import numpy as np
from src.feature_extraction import FeatureExtractor, FeatureCache

@pytest.fixture
def feature_extractor():
    return FeatureExtractor(window_size=60)

@pytest.fixture
def sample_packet_info():
    return {
        'src_ip': '192.168.1.1',
        'dst_ip': '192.168.1.2',
        'src_port': 12345,
        'dst_port': 80,
        'size': 1000,
        'timestamp': 1234567890,
        'flags': 'S'
    }

@pytest.fixture
def feature_cache():
    return FeatureCache(max_size=1000)

def test_extract_features(feature_extractor):
    packet_info = {
        'src_ip': '192.168.1.1',
        'dst_ip': '192.168.1.2',
        'src_port': 12345,
        'dst_port': 80,
        'size': 1000,
        'timestamp': 1234567890,
        'flags': 'S'
    }
    
    features = feature_extractor.extract_features(packet_info)
    assert isinstance(features, dict)
    assert 'packet_count' in features
    assert 'avg_packet_size' in features
    assert features['packet_count'] > 0

def test_feature_cache(feature_cache, sample_packet_info):
    key = f"{sample_packet_info['src_ip']}:{sample_packet_info['dst_ip']}"
    features = {'packet_count': 1, 'avg_packet_size': 1000}
    
    # Test cache insertion
    feature_cache.add(key, features)
    assert feature_cache.get(key) == features
    
    # Test cache hit rate
    assert feature_cache.hit_rate >= 0
    assert feature_cache.hit_rate <= 1

def test_monitor_performance_decorator(feature_extractor, sample_packet_info):
    # The decorator should track execution time
    features = feature_extractor.extract_features(sample_packet_info)
    assert hasattr(feature_extractor.extract_features, '_execution_times')
    assert len(feature_extractor.extract_features._execution_times) > 0

def test_feature_validation(feature_extractor):
    invalid_packet = {
        'src_ip': 'invalid_ip',
        'dst_ip': '192.168.1.2',
        'src_port': -1,  # Invalid port
        'dst_port': 80,
        'size': 'invalid_size',  # Invalid size
        'timestamp': 1234567890,
        'flags': 'INVALID'  # Invalid flag
    }
    
    with pytest.raises(ValueError):
        feature_extractor.extract_features(invalid_packet)

def test_feature_importance(feature_extractor, sample_packet_info):
    # Generate features and check importance scores
    features = feature_extractor.extract_features(sample_packet_info)
    importance_scores = feature_extractor.get_feature_importance()
    
    assert isinstance(importance_scores, dict)
    assert all(score >= 0 for score in importance_scores.values())
    assert sum(importance_scores.values()) > 0
