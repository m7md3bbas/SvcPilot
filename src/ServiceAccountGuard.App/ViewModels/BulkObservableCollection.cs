using System.Collections.ObjectModel;
using System.Collections.Specialized;
using System.ComponentModel;

namespace ServiceAccountGuard.App.ViewModels;

/// <summary>
/// ObservableCollection with single-notification bulk replacement so loading 50–1,000+ rows
/// triggers one layout pass instead of N incremental UI updates.
/// </summary>
public sealed class BulkObservableCollection<T> : ObservableCollection<T>
{
    public void ReplaceAll(IEnumerable<T> newItems)
    {
        CheckReentrancy();

        Items.Clear();
        foreach (var item in newItems)
        {
            Items.Add(item);
        }

        OnPropertyChanged(new PropertyChangedEventArgs(nameof(Count)));
        OnPropertyChanged(new PropertyChangedEventArgs("Item[]"));
        OnCollectionChanged(new NotifyCollectionChangedEventArgs(NotifyCollectionChangedAction.Reset));
    }
}
