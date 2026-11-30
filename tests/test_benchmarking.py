import pytest
from backend.benchmarking.run import benchmark, metrics, CASES


def test_metric_math():
    rows=[{'expected':a,'detected':b} for a,b in [(True,True),(True,False),(False,True),(False,False)]]
    result=metrics(rows)
    assert result['tp']==result['tn']==result['fp']==result['fn']==1
    assert result['precision']==result['recall']==result['false_positive_rate']==result['accuracy']==0.5


def test_empty_metrics():
    assert metrics([])['accuracy'] is None


@pytest.mark.asyncio
async def test_labelled_cases():
    result=await benchmark()
    assert result['cases']==len(CASES)==26
    assert result['raw']['fp']==0
    assert result['raw']['fn']==0
    assert result['after_verification']['fn']==0
